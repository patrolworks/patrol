/**
 * The rows of Compare agents: one per group, in the order the query answered. The group of a dimension that the
 * telemetry did not record says so instead of looking like a second agent with the same name.
 */
import type { CompareGroup } from "../api/types";
import { computeGroupKpis, type GroupKpis } from "./kpis";

export type ArenaRow = {
  id: string;
  label: string;
  rawKey: Record<string, string | null>;
  /** The agent, then the other dimensions of the group (the model, the stage) under it. */
  fields: string[];
  kpi: GroupKpis;
};

/** A value the row shows when the telemetry has none for that dimension. */
export const UNRECORDED = "model not recorded";

export function arenaRows(
  groups: readonly CompareGroup[],
  options: { agentKey: string; unrecorded?: string } = { agentKey: "patrol.harness" },
): ArenaRow[] {
  const unrecorded = options.unrecorded ?? UNRECORDED;
  return groups.map((group) => {
    const entries = Object.entries(group.key).filter(([dimension]) => dimension !== options.agentKey);
    const agent = group.key[options.agentKey] ?? null;
    const others = entries.map(([, value]) => (value === null || value === "" ? unrecorded : value));
    return {
      id: JSON.stringify(group.key),
      label: [agent ?? unrecorded, ...others].join(" · "),
      rawKey: group.key,
      fields: [agent ?? unrecorded, ...others],
      kpi: computeGroupKpis(group),
    };
  });
}
