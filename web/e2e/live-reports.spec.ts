// Reports console against a REAL lab-built server (T-1077): no fixtures, the real API, the real library
// (B5, T-0960) and the real directory inventory filled by the lab sync (T-1192). AC-04 on real data:
// `/`, type an ME name, Enter opens the report with real rows, in 3 interactions.
//
// Skipped unless ADIQ_BASE_URL and ADIQ_E2E_SERVER_BIN are set (boot recipe: playwright-tooling.md §6, with the
// Samba lab environment: LAB_LDAPS_PORT, LAB_SVC_PASSWORD, LAB_CA). Optional inputs:
//   ADIQ_E2E_ME_NAME   the ME report name to type (default "Recently Logged on Users")
//   ADIQ_E2E_REPORT    the library id it must open (default "usr-03")
// Run it by name: `npx playwright test live-reports`; with ADIQ_BASE_URL set the fixture suites would also
// hit the live server and fail.
import { createHash, X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";

import { expect, test } from "@playwright/test";

import { createLocalAccount, nextStepCode } from "./support/lab-server";

const base = process.env["ADIQ_BASE_URL"];
const bin = process.env["ADIQ_E2E_SERVER_BIN"];
const meName = process.env["ADIQ_E2E_ME_NAME"] ?? "Recently Logged on Users";
const reportId = process.env["ADIQ_E2E_REPORT"] ?? "usr-03";
const EVIDENCE = process.env["ADIQ_E2E_EVIDENCE_DIR"] ?? "../factory/demos/evidence/T-1077";

// TLS stays verified: trust is pinned to the server certificate's public key (ADIQ_E2E_CA), as in the sign-in suite.
const caPath = process.env["ADIQ_E2E_CA"];
function pinnedSpki(): string[] {
  if (!caPath) return [];
  const spki = new X509Certificate(readFileSync(caPath)).publicKey.export({ type: "spki", format: "der" });
  return [`--ignore-certificate-errors-spki-list=${createHash("sha256").update(spki).digest("base64")}`];
}
test.use({ launchOptions: { args: pinnedSpki() } });

test.skip(!base || !bin, "set ADIQ_BASE_URL and ADIQ_E2E_SERVER_BIN (source the boot-lab-server.sh env)");

test("an ME name opens a library report with real rows in 3 interactions (AC-04, live)", async ({
  page,
}) => {
  const account = await createLocalAccount(`reports-${Date.now().toString(36)}`);
  const runPosts: unknown[] = [];
  const rowPages: { columns: unknown[]; rows: { cells: unknown[] }[]; rowCount: number }[] = [];
  page.on("response", async (r) => {
    if (/\/api\/v1\/reports\/runs\/[^/]+\/rows/.test(r.url()) && r.ok()) rowPages.push(await r.json());
  });
  page.on("request", (r) => {
    if (r.method() === "POST" && r.url().endsWith("/api/v1/reports/runs")) runPosts.push(r.postData());
  });

  await page.goto("/reports");
  await page.getByLabel("Account name").fill(account.username);
  await page.getByLabel("Password").fill(account.password);
  await page.keyboard.press("Enter");
  await page.getByLabel("Authenticator code").fill(nextStepCode(account.seed));
  await page.keyboard.press("Enter");
  await expect(page.getByRole("button", { name: /^Search reports/ })).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/live-library.png` });

  let interactions = 0;
  await page.keyboard.press("/");
  interactions++;
  const box = page.getByRole("combobox", { name: "Search reports" });
  await expect(box).toBeFocused();
  await box.fill(meName);
  interactions++;
  await expect(page.getByRole("option").first()).toContainText(meName);
  await page.screenshot({ path: `${EVIDENCE}/live-search-hits.png` });
  await page.keyboard.press("Enter");
  interactions++;

  await expect(page).toHaveURL(new RegExp(`/reports/${reportId}`));
  const rows = page.locator("tbody tr[data-row]");
  await expect(rows.first()).toBeVisible({ timeout: 60_000 });
  expect(await rows.count()).toBeGreaterThan(0);
  // Rows must show data, not just exist (T-1077 found 3,859 rows of blank cells): the first row's display name
  // and logon name, as the API returned them, are on screen.
  const first = rowPages[0]?.rows[0]?.cells ?? [];
  const shown = first
    .slice(0, 2)
    .map((c) => (c as { value?: string }).value ?? "")
    .filter((v) => v !== "");
  expect(shown.length, "the API returned a text name for the first row").toBeGreaterThan(0);
  for (const v of shown) await expect(rows.first()).toContainText(v);
  await expect(page.getByRole("button", { name: /generate/i })).toHaveCount(0);
  expect(interactions).toBeLessThanOrEqual(3);
  expect(runPosts).toHaveLength(1);
  await page.screenshot({ path: `${EVIDENCE}/live-results.png` });
});
