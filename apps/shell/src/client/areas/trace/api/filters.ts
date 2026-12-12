import type { GlobalFilters, WindowPreset } from "../components/TopBar";

const HOURS: Record<WindowPreset, number> = {
  "24h": 24,
  "7d": 24 * 7,
  "30d": 24 * 30,
  "90d": 24 * 90,
};

const INTERVALS: Record<WindowPreset, number> = {
  "24h": 3600,
  "7d": 6 * 3600,
  "30d": 86_400,
  "90d": 86_400,
};

export function windowBounds(
  preset: WindowPreset,
  now = new Date(),
): { since: string; until: string; interval: number } {
  const until = now.toISOString();
  const since = new Date(now.getTime() - HOURS[preset] * 3600_000).toISOString();
  return { since, until, interval: INTERVALS[preset] };
}

export function buildFilterMap(filters: GlobalFilters): Record<string, string> {
  const out: Record<string, string> = {};
  if (filters.harness) out["patrol.harness"] = filters.harness;
  if (filters.model) out["gen_ai.response.model"] = filters.model;
  if (filters.stage) out["patrol.stage"] = filters.stage;
  return out;
}
