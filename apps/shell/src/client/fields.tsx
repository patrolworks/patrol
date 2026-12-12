/**
 * Two or more values of the same row, as separate fields instead of one string glued with a dot: each one is its own
 * element, so a reader (and a screen reader) hears them apart.
 */
export function Fields({ items }: { items: readonly (string | null | undefined)[] }) {
  const shown = items.filter((item): item is string => item !== null && item !== undefined && item !== "");
  return (
    <span className="fields">
      {shown.map((item) => (
        <span className="field" key={item}>
          {item}
        </span>
      ))}
    </span>
  );
}
