// Report export out of the box against a REAL lab-built server (M2a-F5 S2): sign in with a local account the
// product's own `account init-local` created, open a library report, export it as CSV, XLSX and PDF through the
// Export menu, and download each file. No fixtures. Each file is checked for its real format (CSV text, an XLSX
// zip, a PDF header) and written to ADIQ_E2E_DOWNLOAD_DIR so the lab script can parse the PDF with the product's
// own PDF reader (lab/e2e/export-pdf.sh).
//
// Skipped unless ADIQ_BASE_URL and ADIQ_E2E_SERVER_BIN are set (boot with lab/e2e/boot-lab-server.sh, with the
// Samba lab environment exported so the inventory has rows). Optional inputs:
//   ADIQ_E2E_REPORT        the library id to open (default "usr-03")
//   ADIQ_E2E_DOWNLOAD_DIR  where the downloaded files are kept (default: a new temporary directory; they hold
//                          directory rows, so never a path that can be committed)
// Run it by name: `npx playwright test export-download`.
import { mkdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { expect, test } from "@playwright/test";

import { exportEveryFormat, openReportWithRows } from "./support/export-formats";
import { createLocalAccount, nextStepCode } from "./support/lab-server";
import { pinnedSpkiArgs } from "./support/pinned-tls";

const base = process.env["ADIQ_BASE_URL"];
const bin = process.env["ADIQ_E2E_SERVER_BIN"];
const reportId = process.env["ADIQ_E2E_REPORT"] ?? "usr-03";
// The first full read of the standard-tier lab (7059 entries) takes 6.5 to 9 minutes after the server starts.
const FIRST_SYNC_MS = 11 * 60_000;

test.use({ launchOptions: { args: pinnedSpkiArgs(process.env["ADIQ_E2E_CA"]) } });
test.skip(
  !base || !bin,
  "set ADIQ_BASE_URL and ADIQ_E2E_SERVER_BIN (source the boot-lab-server.sh env)",
);

test("a report exports to CSV, XLSX and PDF and each file downloads (live)", async ({ page }) => {
  test.setTimeout(FIRST_SYNC_MS + 4 * 60_000);
  const out =
    process.env["ADIQ_E2E_DOWNLOAD_DIR"] ?? mkdtempSync(join(tmpdir(), "export-download-"));
  mkdirSync(out, { recursive: true });
  const account = await createLocalAccount(`export-${Date.now().toString(36)}`);
  await page.goto("/reports");
  await page.getByLabel("Account name").fill(account.username);
  await page.getByLabel("Password").fill(account.password);
  await page.keyboard.press("Enter");
  await page.getByLabel("Authenticator code").fill(nextStepCode(account.seed));
  await page.keyboard.press("Enter");
  await expect(page.getByRole("button", { name: /^Search reports/ })).toBeVisible();

  await openReportWithRows(page, reportId, FIRST_SYNC_MS);
  await exportEveryFormat(page, reportId, out);
});
