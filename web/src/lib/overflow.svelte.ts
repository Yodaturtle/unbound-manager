/**
 * Calculates how many items fit into a row. The remaining ones move to a menu.
 * With very little space only one item stays next to a "…" button.
 */
export function fitting(widths: number[], menu: number, gap: number, space: number): number {
  const total = widths.reduce((a, b) => a + b + gap, -gap);
  if (total <= space) return widths.length;
  let used = menu;
  let n = 0;
  for (const w of widths) {
    if (used + gap + w > space) break;
    used += gap + w;
    n++;
  }
  return n;
}
