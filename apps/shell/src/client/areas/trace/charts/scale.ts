/** Pure linear/time SVG coordinate scales and segmented path builder preserving null gaps. */

export function linearScale(
  domainMin: number,
  domainMax: number,
  rangeMin: number,
  rangeMax: number,
): (value: number) => number {
  const span = domainMax - domainMin;
  if (span <= 0 || !Number.isFinite(span)) {
    return () => (rangeMin + rangeMax) / 2;
  }
  return (value: number) => rangeMin + ((value - domainMin) / span) * (rangeMax - rangeMin);
}

export function numericExtent(values: readonly (number | null)[], floorZero = false): [number, number] {
  const valid = values.filter((v): v is number => v !== null && Number.isFinite(v));
  if (valid.length === 0) return [0, 1];
  let min = floorZero ? Math.min(0, ...valid) : Math.min(...valid);
  let max = Math.max(...valid);
  if (min === max) {
    min = floorZero ? 0 : min - 1;
    max = max + 1;
  }
  return [min, max];
}

export function splitSegments(points: readonly { x: number; y: number | null }[]): { x: number; y: number }[][] {
  const segments: { x: number; y: number }[][] = [];
  let current: { x: number; y: number }[] = [];
  for (const pt of points) {
    if (pt.y === null || !Number.isFinite(pt.y)) {
      if (current.length > 0) {
        segments.push(current);
        current = [];
      }
      continue;
    }
    current.push({ x: pt.x, y: pt.y });
  }
  if (current.length > 0) segments.push(current);
  return segments;
}

export const SERIES_COLORS = [
  "var(--series-1)",
  "var(--series-2)",
  "var(--series-3)",
  "var(--series-4)",
  "var(--series-5)",
  "var(--series-6)",
] as const;

/**
 * The colours of one chart: each series keeps the colour its id hashes to, and a series that would repeat one already
 * taken moves to the next free slot. Two agents are therefore never the same colour in the same picture, and `codex`
 * keeps its colour from one page to the next.
 */
export function seriesColors(ids: readonly string[]): Map<string, string> {
  const taken = new Set<string>();
  const found = new Map<string, string>();
  for (const id of ids) {
    const slot = SERIES_COLORS.indexOf(seriesColorFor(id) as (typeof SERIES_COLORS)[number]);
    for (let step = 0; step < SERIES_COLORS.length; step++) {
      const candidate = SERIES_COLORS[(slot + step) % SERIES_COLORS.length] as string;
      if (!taken.has(candidate)) {
        taken.add(candidate);
        found.set(id, candidate);
        break;
      }
    }
  }
  return found;
}

/** Stable slot per series id, so an agent keeps its color across metrics and pages. */
export function seriesColorFor(id: string): string {
  let hash = 2166136261;
  for (let i = 0; i < id.length; i++) {
    hash ^= id.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return SERIES_COLORS[Math.abs(hash) % SERIES_COLORS.length] as string;
}
