/**
 * Whether a row of tabs has more than it shows. The fade on the edge is a promise that something is there: it only
 * appears when the content really goes past the border.
 */
export function overflows(scrollWidth: number, clientWidth: number): boolean {
  // A one-pixel tolerance: the last tab can round its width and never overflow, and a fade would then be a lie.
  return scrollWidth - clientWidth > 1;
}
