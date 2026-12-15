#!/usr/bin/env bun
/** Patrol CLI: board/card operations and the fake Spec vertical over the SQLite state. */

import { readFileSync } from "node:fs";
import {
  addCard,
  type CardView,
  type ExecutionView,
  readBoardByColumn,
  readCardView,
  runSpec,
  type SelectionView,
  stateDbPath,
  stopCard,
} from "../../../packages/engine/src/index.ts";
import { CARD_COLUMNS, type CardColumn, type CardRow } from "../../../packages/store/src/index.ts";

class CliUsageError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CliUsageError";
  }
}

interface ParsedArgs {
  command: string | undefined;
  positionals: string[];
  state: string | undefined;
  config: string | undefined;
  plugins: string[];
  repo: string | undefined;
  title: string | undefined;
  description: string | undefined;
  workflow: string | undefined;
  key: string | undefined;
  json: boolean;
  help: boolean;
  version: boolean;
}

const VALUE_FLAGS = new Set([
  "--state",
  "--config",
  "--plugins",
  "--repo",
  "--title",
  "--description",
  "--workflow",
  "--key",
]);
const BOOLEAN_FLAGS = new Set(["--json", "--help", "-h", "--version", "-v"]);

const HELP = `Patrol CLI

Usage:
  patrol <command> [options]
  patrol help
  patrol version

Commands:
  add      Add a card to the board: --repo <owner/name> --title <text> --key <key>
           [--description <text>] [--workflow <name>]
  board    Show all board columns
  show     Show one card, its executions, artifact, receipts, scores and selections
  start    Run the fake Spec vertical for one card: <key> --config <file> [--plugins <dir>]...
  status   Show a short status for one card
  stop     Stop a non-terminal card (blocked/stopped; preserves artifacts and selections)
  help     Show this help
  version  Print the CLI version

Options:
  --state <dir>        State directory (default: $PATROL_STATE or .patrol)
  --config <file>      Strict patrol.yaml configuration (start; default: patrol.yaml)
  --plugins <dir>      Plugin root to load (start; repeatable; default: plugins)
  --repo <owner/name>  Repository for add
  --title <text>       Card title for add
  --description <text> Card description for add
  --workflow <name>    Workflow name for add/start
  --key <key>          Card key for add
  --json               Print machine-readable JSON where supported
  -h, --help           Show this help
  -v, --version        Print the CLI version

Exit codes: 0 success, 1 runtime or validation error, 2 usage error.
`;

function parseArgs(argv: readonly string[]): ParsedArgs {
  const parsed: ParsedArgs = {
    command: undefined,
    positionals: [],
    state: undefined,
    config: undefined,
    plugins: [],
    repo: undefined,
    title: undefined,
    description: undefined,
    workflow: undefined,
    key: undefined,
    json: false,
    help: false,
    version: false,
  };
  for (let index = 0; index < argv.length; index += 1) {
    const token = argv[index];
    if (token === undefined) break;
    if (token === "--") {
      for (const rest of argv.slice(index + 1)) {
        if (parsed.command === undefined) parsed.command = rest;
        else parsed.positionals.push(rest);
      }
      break;
    }
    if (token.startsWith("-")) {
      const separator = token.indexOf("=");
      const flag = separator >= 0 ? token.slice(0, separator) : token;
      const inline = separator >= 0 ? token.slice(separator + 1) : undefined;
      if (BOOLEAN_FLAGS.has(flag)) {
        if (inline !== undefined) throw new CliUsageError(`flag ${flag} takes no value`);
        if (flag === "--json") parsed.json = true;
        else if (flag === "--help" || flag === "-h") parsed.help = true;
        else if (flag === "--version" || flag === "-v") parsed.version = true;
        continue;
      }
      if (VALUE_FLAGS.has(flag)) {
        let value = inline;
        if (value === undefined) {
          index += 1;
          value = argv[index];
          if (value === undefined) throw new CliUsageError(`flag ${flag} needs a value`);
        }
        switch (flag) {
          case "--state":
            parsed.state = value;
            break;
          case "--config":
            parsed.config = value;
            break;
          case "--plugins":
            parsed.plugins.push(value);
            break;
          case "--repo":
            parsed.repo = value;
            break;
          case "--title":
            parsed.title = value;
            break;
          case "--description":
            parsed.description = value;
            break;
          case "--workflow":
            parsed.workflow = value;
            break;
          case "--key":
            parsed.key = value;
            break;
        }
        continue;
      }
      throw new CliUsageError(`unknown flag ${token}`);
    }
    if (parsed.command === undefined) parsed.command = token;
    else parsed.positionals.push(token);
  }
  return parsed;
}

function cliVersion(): string {
  try {
    const raw = readFileSync(new URL("../../../package.json", import.meta.url), "utf8");
    const data = JSON.parse(raw) as { version?: unknown };
    return typeof data.version === "string" ? data.version : "0.0.0";
  } catch {
    return "0.0.0";
  }
}

function titleCase(value: string): string {
  return `${value.slice(0, 1).toUpperCase()}${value.slice(1)}`;
}

function stateDirOf(parsed: ParsedArgs): string {
  if (parsed.state !== undefined && parsed.state.length > 0) return parsed.state;
  const envState = process.env.PATROL_STATE;
  if (envState !== undefined && envState.length > 0) return envState;
  return ".patrol";
}

function requireNoPositionals(command: string, parsed: ParsedArgs): void {
  if (parsed.positionals.length > 0) {
    throw new CliUsageError(`${command} takes no positional arguments`);
  }
}

function requireTarget(command: string, parsed: ParsedArgs): string {
  if (parsed.positionals.length !== 1) {
    throw new CliUsageError(`usage: patrol ${command} <key> [options]`);
  }
  const target = parsed.positionals[0];
  if (target === undefined || target.length === 0) {
    throw new CliUsageError(`usage: patrol ${command} <key> [options]`);
  }
  return target;
}

function requireOption(command: string, name: string, value: string | undefined): string {
  if (value === undefined || value.trim().length === 0) {
    throw new CliUsageError(`${command} requires ${name}`);
  }
  return value;
}

function renderBoard(columns: Record<CardColumn, CardRow[]>): string {
  const lines: string[] = [];
  for (const column of CARD_COLUMNS) {
    const cards = columns[column];
    lines.push(`${titleCase(column)} (${cards.length})`);
    for (const card of cards) {
      lines.push(
        `  ${card.key}  ${card.repo}  ${card.title}  state=${card.state} stage=${card.stage ?? "none"} workflow=${card.workflow}`,
      );
    }
  }
  return `${lines.join("\n")}\n`;
}

function latestExecution(view: CardView): ExecutionView | null {
  return view.executions.at(-1) ?? null;
}

function winnerSlot(view: CardView, selection: SelectionView | null): string {
  if (selection === null || selection.winnerExecution === null) return "none";
  const execution = view.executions.find((entry) => entry.id === selection.winnerExecution);
  return execution?.slot ?? selection.winnerExecution;
}

function renderShow(view: CardView): string {
  const { card } = view;
  const lines: string[] = [
    `Card ${card.key}`,
    `  repo: ${card.repo}`,
    `  title: ${card.title}`,
    `  description: ${card.description}`,
    `  column: ${card.columnName}  state: ${card.state}  stage: ${card.stage ?? "none"}  workflow: ${card.workflow}  generation: ${card.generation}`,
    "Executions:",
  ];
  if (view.executions.length === 0) lines.push("  (none)");
  for (const execution of view.executions) {
    lines.push(
      `  ${execution.id} slot=${execution.slot} candidate=${execution.candidate} status=${execution.status} dispatch=${execution.dispatchKey} attempt=${execution.attempt} round=${execution.round} reason=${execution.reason}`,
    );
  }
  lines.push("Artifacts:");
  if (view.artifacts.length === 0) lines.push("  (none)");
  for (const artifact of view.artifacts) {
    lines.push(`  ${artifact.kind} ${artifact.id} sha256=${artifact.sha256} size=${artifact.size}`);
    for (const contentLine of artifact.content.split("\n")) {
      lines.push(`    ${contentLine}`);
    }
  }
  lines.push("Receipts:");
  if (view.receipts.length === 0) lines.push("  (none)");
  for (const receipt of view.receipts) {
    lines.push(`  ${receipt.status} ${receipt.id} execution=${receipt.executionId}`);
  }
  lines.push("Scores:");
  if (view.scores.length === 0) lines.push("  (none)");
  for (const score of view.scores) {
    lines.push(`  ${score.category}: ${score.score} - ${score.evidence}`);
  }
  lines.push("Selections:");
  if (view.selections.length === 0) lines.push("  (none)");
  for (const selection of view.selections) {
    lines.push(
      `  round=${selection.round} ${selection.id} winner=${winnerSlot(view, selection)} winner_execution=${selection.winnerExecution ?? "none"} reason=${selection.reason}`,
    );
    lines.push(`    digests=${JSON.stringify(selection.digests)}`);
  }
  return `${lines.join("\n")}\n`;
}

function renderStatus(view: CardView): string {
  const { card } = view;
  const execution = latestExecution(view);
  const selection = view.selections.at(-1) ?? null;
  const artifact = view.artifacts.at(-1) ?? null;
  const lines = [
    `${card.key}: ${card.columnName}/${card.state} stage=${card.stage ?? "none"} (workflow ${card.workflow})`,
    execution === null
      ? "execution: none"
      : `execution: ${execution.id} dispatch=${execution.dispatchKey} slot=${execution.slot} status=${execution.status} reason=${execution.reason}`,
    selection === null
      ? "selection: none"
      : `selection: ${selection.id} winner=${winnerSlot(view, selection)} reason=${selection.reason}`,
    artifact === null
      ? "artifact: none"
      : `artifact: ${artifact.kind} sha256=${artifact.sha256} size=${artifact.size}`,
    `scores: ${view.scores.map((score) => `${score.category}=${score.score}`).join(", ") || "none"}`,
  ];
  return `${lines.join("\n")}\n`;
}

function statusPayload(view: CardView): unknown {
  return {
    card: view.card,
    execution: latestExecution(view),
    selection: view.selections.at(-1) ?? null,
    artifact: view.artifacts.at(-1) ?? null,
    scores: view.scores,
  };
}

function outputJson(value: unknown): void {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

function execute(parsed: ParsedArgs): number {
  if (parsed.version) {
    process.stdout.write(`${cliVersion()}\n`);
    return 0;
  }
  if (parsed.help || parsed.command === "help") {
    process.stdout.write(HELP);
    return 0;
  }
  if (parsed.command === "version") {
    if (parsed.positionals.length > 0) {
      throw new CliUsageError("version takes no positional arguments");
    }
    process.stdout.write(`${cliVersion()}\n`);
    return 0;
  }
  if (parsed.command === undefined) {
    process.stdout.write(HELP);
    return 0;
  }
  const stateDir = stateDirOf(parsed);
  const dbPath = stateDbPath(stateDir);
  switch (parsed.command) {
    case "add": {
      requireNoPositionals("add", parsed);
      const key = requireOption("add", "--key", parsed.key);
      const repo = requireOption("add", "--repo", parsed.repo);
      const title = requireOption("add", "--title", parsed.title);
      const card = addCard({
        stateDir,
        key,
        repo,
        title,
        ...(parsed.description === undefined ? {} : { description: parsed.description }),
        ...(parsed.workflow === undefined ? {} : { workflow: parsed.workflow }),
      });
      if (parsed.json) outputJson(card);
      else {
        process.stdout.write(
          `card ${card.key}: ${titleCase(card.columnName)}/${card.state} ${card.repo} "${card.title}"\n`,
        );
      }
      return 0;
    }
    case "board": {
      requireNoPositionals("board", parsed);
      const columns = readBoardByColumn(dbPath);
      if (parsed.json) outputJson({ columns });
      else process.stdout.write(renderBoard(columns));
      return 0;
    }
    case "show": {
      const key = requireTarget("show", parsed);
      const view = readCardView(dbPath, key);
      if (view === null) throw new Error(`card ${key} not found`);
      if (parsed.json) outputJson(view);
      else process.stdout.write(renderShow(view));
      return 0;
    }
    case "status": {
      const key = requireTarget("status", parsed);
      const view = readCardView(dbPath, key);
      if (view === null) throw new Error(`card ${key} not found`);
      if (parsed.json) outputJson(statusPayload(view));
      else process.stdout.write(renderStatus(view));
      return 0;
    }
    case "start": {
      const key = requireTarget("start", parsed);
      const configPath = parsed.config ?? "patrol.yaml";
      const pluginDirs = parsed.plugins.length > 0 ? parsed.plugins : ["plugins"];
      const result = runSpec({
        stateDir,
        cardKey: key,
        configPath,
        pluginDirs,
        ...(parsed.workflow === undefined ? {} : { workflowName: parsed.workflow }),
      });
      if (parsed.json) {
        outputJson({ ...result.view, idempotent: result.idempotent });
      } else {
        const selection = result.view.selections.at(-1) ?? null;
        const artifact = result.view.artifacts.at(-1) ?? null;
        process.stdout.write(
          `${result.card.key}: ${result.card.columnName}/${result.card.state}${result.idempotent ? " (already recorded)" : ""}\n`,
        );
        process.stdout.write(
          `  selection: ${selection?.id ?? "none"} winner=${winnerSlot(result.view, selection)} reason=${selection?.reason ?? "none"}\n`,
        );
        process.stdout.write(`  digests: ${JSON.stringify(selection?.digests ?? {})}\n`);
        if (artifact !== null) {
          process.stdout.write(
            `  artifact: ${artifact.kind} ${artifact.id} sha256=${artifact.sha256} size=${artifact.size}\n`,
          );
        }
      }
      return 0;
    }
    case "stop": {
      const key = requireTarget("stop", parsed);
      const result = stopCard({ stateDir, cardKey: key });
      if (parsed.json) {
        outputJson({
          card: result.card,
          cancelled_executions: result.cancelledExecutions,
          view: result.view,
        });
      } else {
        process.stdout.write(
          `card ${result.card.key}: ${titleCase(result.card.columnName)}/${result.card.state}${result.cancelledExecutions.length > 0 ? ` (cancelled ${result.cancelledExecutions.length} running execution(s))` : ""}\n`,
        );
      }
      return 0;
    }
    default:
      throw new CliUsageError(
        `unknown command ${JSON.stringify(parsed.command)}; run "patrol help"`,
      );
  }
}

export function runCli(argv: readonly string[]): number {
  try {
    const parsed = parseArgs(argv);
    return execute(parsed);
  } catch (error) {
    if (error instanceof CliUsageError) {
      process.stderr.write(`patrol: ${error.message}\n`);
      return 2;
    }
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`patrol: ${message}\n`);
    return 1;
  }
}

if (import.meta.main) {
  process.exit(runCli(process.argv.slice(2)));
}
