import { describe, expect, it } from "vitest";

import { collectContributions } from "../../app/modules";
import { reportsModule } from ".";

describe("reports module", () => {
  const got = collectContributions([reportsModule]);

  it("registers a Reports palette entry for the library route", () => {
    const entry = got.palette.find((e) => e.id === "reports.library");
    expect(entry).toMatchObject({ label: "Reports", route: "/reports" });
    expect(entry?.keywords.length).toBeGreaterThan(0);
    expect(got.routes.map((r) => r.path)).toContain(entry?.route);
  });
});
