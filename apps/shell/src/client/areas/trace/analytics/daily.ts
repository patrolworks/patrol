/**
 * The activity of the window as one bar per day, stacked by agent: the empty days are drawn as zero, so a window with
 * activity on one Tuesday reads as exactly that.
 */
export type DailyPoint = { time: string; value: number | null };
export type DailySeries = { id: string; label: string; points: readonly DailyPoint[] };
export type DailySegment = { id: string; label: string; value: number };
export type DailyBar = { day: string; total: number; segments: DailySegment[] };

const dayOf = (iso: string): string => iso.slice(0, 10);

/** Every day of the window, oldest first, including the ones with nothing. */
export function daysBetween(since: string, until: string): string[] {
  const days: string[] = [];
  const end = new Date(`${dayOf(until)}T00:00:00.000Z`);
  for (let at = new Date(`${dayOf(since)}T00:00:00.000Z`); at <= end; at = new Date(at.getTime() + 86_400_000))
    days.push(dayOf(at.toISOString()));
  return days;
}

/** One bar per day: the value of each series summed into its day, and zero where nothing happened. */
export function dailyBars(series: readonly DailySeries[], days: readonly string[]): DailyBar[] {
  return days.map((day) => {
    const segments = series.map((s) => ({
      id: s.id,
      label: s.label,
      value: s.points.filter((point) => dayOf(point.time) === day).reduce((sum, point) => sum + (point.value ?? 0), 0),
    }));
    return { day, total: segments.reduce((sum, segment) => sum + segment.value, 0), segments };
  });
}

/** The instant of the most recent point any series has: what "data through" means for this window. */
export function latestTime(series: readonly DailySeries[]): string | null {
  const times = series.flatMap((s) => s.points.map((point) => point.time)).sort();
  return times.at(-1) ?? null;
}
