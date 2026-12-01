// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { describe, expect, it } from "vitest";

import componentsCss from "./components.css?raw";
import { Highlight, normalizeRanges } from "./index";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

function render(text: string, ranges: Array<readonly [number, number]>) {
  const host = document.createElement("div");
  act(() => createRoot(host).render(<Highlight text={text} ranges={ranges} />));
  return host;
}
const marks = (h: HTMLElement) => [...h.querySelectorAll("mark")].map((m) => m.textContent);

describe("Highlight", () => {
  it("marks ranges as mark elements and keeps the full text", () => {
    const h = render("Priya Raman", [
      [0, 5],
      [6, 11],
    ]);
    expect(marks(h)).toEqual(["Priya", "Raman"]);
    expect(h.textContent).toBe("Priya Raman");
  });
  it("counts code points: an astral character is one unit", () => {
    const h = render("😀ab😀cd", [[3, 4]]);
    expect(marks(h)).toEqual(["😀"]);
    expect(h.textContent).toBe("😀ab😀cd");
  });
  it("clips ranges, drops empty and inverted ones, merges overlaps and touching ranges", () => {
    expect(
      normalizeRanges(
        [
          [-3, 2],
          [1, 4],
          [4, 6],
          [9, 20],
          [5, 5],
          [7, 3],
        ],
        10,
      ),
    ).toEqual([
      [0, 6],
      [9, 10],
    ]);
    expect(
      marks(
        render("abcdef", [
          [4, 99],
          [2, 5],
          [0, 0],
        ]),
      ),
    ).toEqual(["cdef"]);
  });
  it("renders text only, never markup", () => {
    const h = render("<b>x</b>", [[0, 3]]);
    expect(h.querySelector("b")).toBeNull();
    expect(marks(h)).toEqual(["<b>"]);
    expect(h.textContent).toBe("<b>x</b>");
  });
  it("renders plain text with no usable range", () => {
    const h = render("abc", [[5, 9]]);
    expect(h.querySelector("mark")).toBeNull();
    expect(h.textContent).toBe("abc");
  });
  it("marks with weight as well as colour", () => {
    expect(componentsCss).toMatch(
      /\.diq-highlight\s*\{[^}]*font-weight:\s*var\(--diq-weight-semibold\)/s,
    );
    expect(componentsCss).toMatch(/\.diq-highlight\s*\{[^}]*color:\s*var\(--diq-signal-text\)/s);
  });
});
