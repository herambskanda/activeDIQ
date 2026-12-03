import { type ReactNode } from "react";

/** A matched stretch: `[start, end)` counted in Unicode code points (not UTF-16 units, not bytes). */
export type HighlightRange = readonly [start: number, end: number];

/**
 * Clips ranges to `[0, length]`, drops empty, inverted and non-integer ones, sorts, and merges
 * overlapping or touching ranges. Pure; exported for tests.
 */
export function normalizeRanges(
  ranges: readonly HighlightRange[],
  length: number,
): HighlightRange[] {
  const clipped: Array<[number, number]> = [];
  for (const [s, e] of ranges) {
    if (!Number.isFinite(s) || !Number.isFinite(e)) continue;
    const start = Math.max(0, Math.floor(s));
    const end = Math.min(length, Math.ceil(e));
    if (end > start) clipped.push([start, end]);
  }
  clipped.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged: Array<[number, number]> = [];
  for (const r of clipped) {
    const last = merged[merged.length - 1];
    if (last && r[0] <= last[1]) last[1] = Math.max(last[1], r[1]);
    else merged.push(r);
  }
  return merged;
}

/**
 * Text with matched stretches marked. `ranges` are code-point offsets, as the directory search API
 * returns them. The text is only ever rendered as text nodes (React escapes it): a value such as
 * `<b>x</b>` shows literally. A match is heavier as well as coloured, so it never rests on colour
 * alone. Renders a fragment, so it sits inside whatever truncating element the row already has.
 */
export function Highlight({
  text,
  ranges,
}: {
  readonly text: string;
  readonly ranges: readonly HighlightRange[];
}): ReactNode {
  if (ranges.length === 0) return <>{text}</>;
  const points = Array.from(text);
  const merged = normalizeRanges(ranges, points.length);
  if (merged.length === 0) return <>{text}</>;
  const parts: ReactNode[] = [];
  let at = 0;
  merged.forEach(([s, e], i) => {
    if (s > at) parts.push(points.slice(at, s).join(""));
    parts.push(
      <mark key={i} className="diq-highlight">
        {points.slice(s, e).join("")}
      </mark>,
    );
    at = e;
  });
  if (at < points.length) parts.push(points.slice(at).join(""));
  return <>{parts}</>;
}
