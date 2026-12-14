import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const css = readFileSync(new URL("./connections.css", import.meta.url), "utf8");
/** The declarations of the rule whose selector list is exactly `selector`. */
const rule = (selector: string) =>
  css.split("}").find(
    (r) =>
      r
        .split("{")[0]
        ?.replace(/\/\*[\s\S]*?\*\//g, "")
        .trim() === selector,
  ) ?? "";

describe("directory screen styles", () => {
  it("wraps the transport cards' text instead of cutting it off", () => {
    const wrapped = rule(".cn-form .diq-card__title,\n.cn-form .diq-card__desc");
    expect(wrapped).toContain("white-space: normal");
    expect(wrapped).toContain("overflow: visible");
  });

  it("draws links in the signal colour from the tokens", () => {
    expect(rule(".cn-page a")).toContain("color: var(--diq-signal-text)");
  });
});
