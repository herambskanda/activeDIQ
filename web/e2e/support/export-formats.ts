// Opening a report with rows and exporting it through the Export menu, for the suites that drive a
// REAL lab-built server (M2a-F5 S2 and S7). Test code only.
import { writeFileSync } from "node:fs";

import { expect, type Page } from "@playwright/test";

const formats = [
  { menu: "CSV", type: /^text\/csv/, ext: "csv" },
  {
    menu: "XLSX",
    type: /^application\/vnd\.openxmlformats-officedocument\.spreadsheetml\.sheet/,
    ext: "xlsx",
  },
  { menu: "PDF", type: /^application\/pdf/, ext: "pdf" },
] as const;

/**
 * The report says "Not synced yet" until the first full read of the lab directory ends, and a run is a
 * snapshot: open the report again until a run has rows (the server reuses a run for 60 s, so a new one
 * comes about once a minute).
 */
export async function openReportWithRows(
  page: Page,
  reportId: string,
  timeout: number,
): Promise<void> {
  await expect(async () => {
    await page.goto(`/reports/${reportId}`);
    await expect(page.locator("tbody tr[data-row]").first()).toBeVisible({ timeout: 10_000 });
  }).toPass({ timeout, intervals: [10_000] });
}

/**
 * Exports the report on screen as CSV, XLSX and PDF, downloads each and checks its content type and real
 * format. Files are written to `out` as export-<reportId>.<ext>; they hold directory rows.
 */
export async function exportEveryFormat(page: Page, reportId: string, out: string): Promise<void> {
  for (const f of formats) {
    await page.getByRole("button", { name: "Export", exact: true }).click();
    await page.getByRole("menuitem", { name: new RegExp(`^${f.menu}`) }).click();
    const ready = page.getByRole("status").filter({ hasText: `${f.menu} file ready` });
    await expect(ready).toBeVisible({ timeout: 60_000 });
    const download = page.waitForEvent("download");
    await ready.getByRole("link", { name: "Download" }).click();
    const d = await download;
    const path = `${out}/export-${reportId}.${f.ext}`;
    await d.saveAs(path);
    expect(await d.failure(), `download of ${f.menu}`).toBeNull();
    // The same link again with the page's session, to read the content type the server sent.
    const href = await ready.getByRole("link", { name: "Download" }).getAttribute("href");
    const res = await page.request.get(href ?? "");
    expect(res.status(), `${f.menu} file status`).toBe(200);
    expect(res.headers()["content-type"] ?? "", `${f.menu} content type`).toMatch(f.type);
    const body = await res.body();
    expect(body.length, `${f.menu} body`).toBeGreaterThan(100);
    writeFileSync(path, body);
    if (f.ext === "pdf") expect(body.subarray(0, 5).toString("latin1")).toBe("%PDF-");
    if (f.ext === "xlsx") expect(body.subarray(0, 2).toString("latin1")).toBe("PK");
    if (f.ext === "csv") expect(body.toString("utf8").split("\n").length).toBeGreaterThan(1);
  }
}
