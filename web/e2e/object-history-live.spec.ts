// The History tab against a LIVE server on the Samba lab (M2a-F4 S7, plan section 8): no fixtures. It creates one
// user in the lab, waits for the sync, then edits, moves and renames it with samba-tool and reads each row on the
// page. Skipped unless ADIQ_BASE_URL, ADIQ_E2E_SESSION and LAB_CONTAINER are set; boot as for live-user-search
// (README). ADIQ_E2E_CA pins the lab certificate. ADIQ_E2E_SYNC_MS bounds each wait (default 6 minutes, one
// incremental cadence and some). The user is deleted at the end. A proof run sets ADIQ_E2E_REQUIRE_LIVE=1: a
// missing variable then fails the test instead of skipping it.
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { expect, test, type Page } from "@playwright/test";

import { waitForFirstSync } from "./support/first-sync";
import { pinnedSpkiArgs } from "./support/pinned-tls";

const run = promisify(execFile);
const base = process.env["ADIQ_BASE_URL"];
const session = process.env["ADIQ_E2E_SESSION"];
const container = process.env["LAB_CONTAINER"];
const EVIDENCE = process.env["ADIQ_E2E_EVIDENCE_DIR"] ?? "../factory/demos/evidence/M2a-F4-S7";
const syncMs = Number(process.env["ADIQ_E2E_SYNC_MS"] ?? "360000");

const missing = !base || !session || !container;
test.skip(
  missing && process.env["ADIQ_E2E_REQUIRE_LIVE"] !== "1",
  "set ADIQ_BASE_URL, ADIQ_E2E_SESSION, LAB_CONTAINER",
);
test.use({
  ignoreHTTPSErrors: process.env["ADIQ_E2E_INSECURE"] === "1",
  launchOptions: { args: pinnedSpkiArgs(process.env["ADIQ_E2E_CA"]) },
});

const sambaTool = (...args: string[]) =>
  run("docker", ["exec", container ?? "", "samba-tool", ...args]);

/** Reloads until the timeline shows the row, at most syncMs. */
async function waitForRow(page: Page, row: RegExp) {
  await expect(async () => {
    await page.reload();
    await expect(page.getByRole("listitem").filter({ hasText: row }).first()).toBeVisible({
      timeout: 5_000,
    });
  }).toPass({ timeout: syncMs, intervals: [10_000] });
}

test("edit, move and rename in the directory show on the user's History tab", async ({
  page,
  context,
}) => {
  expect(missing, "set ADIQ_BASE_URL, ADIQ_E2E_SESSION, LAB_CONTAINER").toBe(false);
  test.setTimeout(5 * syncMs);
  const sam = `f4s7-${Date.now() % 1_000_000}`;
  await context.addCookies([
    {
      name: "__Host-adiq_session",
      value: session ?? "",
      url: base ?? "",
      httpOnly: true,
      secure: true,
      sameSite: "Strict",
    },
  ]);
  await sambaTool("user", "create", sam, "--random-password");
  try {
    await waitForFirstSync(page, sam, { timeoutMs: syncMs });
    await page.goto(`/directory/users?q=${sam}`);
    await page
      .getByRole("link", { name: new RegExp(sam) })
      .first()
      .click();
    await page.getByRole("tab", { name: "History" }).click();

    await sambaTool("user", "disable", sam);
    await waitForRow(page, /Edited/);
    await sambaTool("user", "move", sam, "OU=Managed");
    await waitForRow(page, /Moved to CN=.*OU=Managed/);
    await sambaTool("user", "rename", sam, `--force-new-cn=${sam}-renamed`);
    await waitForRow(page, new RegExp(`Renamed; now CN=${sam}-renamed`));

    await expect(page.getByText(/who: not recorded/).first()).toBeVisible();
    await expect(page.getByText(/History is kept from the first sync/)).toBeVisible();
    await page.screenshot({ path: `${EVIDENCE}/history-live.png`, fullPage: true });
  } finally {
    await sambaTool("user", "delete", sam);
  }
});
