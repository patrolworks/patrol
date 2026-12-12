import type { StatusTone } from "./format.ts";

export type Line = { execution_id: string; seq: number; received_at: number; kind: string; payload: string };

export type FormattedEvent = {
  key: string;
  executionId: string;
  seq: number;
  time: string;
  kindLabel: string;
  tone: StatusTone;
  text: string;
};

function textOf(line: Line): string {
  try {
    const parsed = JSON.parse(line.payload) as Record<string, unknown>;
    const assistant = parsed.assistantMessageEvent as Record<string, unknown> | undefined;
    if (typeof assistant?.delta === "string") return assistant.delta;
    if (typeof parsed.text === "string") return parsed.text;
    const item = parsed.item as Record<string, unknown> | undefined;
    if (typeof item?.text === "string") return item.text;
    const message = parsed.message as Record<string, unknown> | undefined;
    if (typeof message?.content === "string") return message.content;
    if (typeof parsed.tool === "string") {
      const cmd = typeof parsed.command === "string" ? `: ${parsed.command}` : "";
      return `${parsed.tool}${cmd}`;
    }
    if (typeof parsed.type === "string") return parsed.type;
  } catch {
    return line.payload;
  }
  return line.payload;
}

function toneOf(kind: string): { label: string; tone: StatusTone } {
  switch (kind) {
    case "delta":
    case "message":
      return { label: "response", tone: "neutral" };
    case "tool":
      return { label: "tool", tone: "accent" };
    case "error":
      return { label: "error", tone: "error" };
    case "final":
      return { label: "end", tone: "ok" };
    default:
      return { label: kind, tone: "neutral" };
  }
}

export function formatLines(lines: readonly Line[]): string {
  let output = "";
  let previous = "";
  for (const line of lines) {
    const text = textOf(line);
    if (line.kind === "delta" && previous === "delta") output += text;
    else output += `${output ? "\n" : ""}[${line.kind}] ${text}`;
    previous = line.kind;
  }
  return output;
}

export function summarizeEvents(lines: readonly Line[], locale = "en"): FormattedEvent[] {
  const result: FormattedEvent[] = [];
  for (const line of lines) {
    const text = textOf(line);
    const prev = result.at(-1);
    if (line.kind === "delta" && prev && prev.executionId === line.execution_id && prev.kindLabel === "response") {
      prev.text += text;
      prev.seq = line.seq;
      continue;
    }
    const { label, tone } = toneOf(line.kind);
    const time = line.received_at
      ? new Date(line.received_at * 1000).toLocaleTimeString(locale, {
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        })
      : "--:--:--";
    result.push({
      key: `${line.execution_id}-${line.seq}`,
      executionId: line.execution_id,
      seq: line.seq,
      time,
      kindLabel: label,
      tone,
      text,
    });
  }
  return result;
}
