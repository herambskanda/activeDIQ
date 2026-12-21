import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const css = readFileSync(new URL("./reports.css", import.meta.url), "utf8");

describe("report screen styles", () => {
  it("draws links in the signal colour from the tokens, buttons excepted", () => {
    expect(css).toMatch(
      /\.rp-page a:not\(\.diq-btn\),\s*\.rp-sheet a:not\(\.diq-btn\) \{\s*color: var\(--diq-signal-text\)/,
    );
  });

  it("keeps links inside a sentence underlined, so colour is not the only signal", () => {
    expect(css).toMatch(/\.rp-page p a:not\(\.diq-btn\)[^{]*\{\s*text-decoration: underline/);
  });
});
