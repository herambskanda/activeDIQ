// Demo screenshots for M2a scenes 1a, 4a (live overview), 4d and 5g (factory/demos/M2a/screenshot-plan.md).
// Run it against a booted lab server that already has an Active directory with synced objects and the lab mail
// sink (lab/e2e/boot-lab-server.sh up, then source its env file). Skipped unless ADIQ_BASE_URL and
// ADIQ_E2E_SERVER_BIN are set. Shots hold directory rows: ADIQ_E2E_DOWNLOAD_DIR must not be a path that can be
// committed (default: a new temp directory). The 5g shot needs ADIQ_MAIL_API (Mailpit) with a mail already in it.
import { mkdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { expect, test, type Page } from "@playwright/test";

import { createLocalAccount, STEP_SECONDS, totp } from "./support/lab-server";
import { pinnedSpkiArgs } from "./support/pinned-tls";

const base = process.env["ADIQ_BASE_URL"];
const bin = process.env["ADIQ_E2E_SERVER_BIN"];
const sink = process.env["ADIQ_MAIL_API"];

test.skip(!base || !bin, "set ADIQ_BASE_URL and ADIQ_E2E_SERVER_BIN (boot-lab-server.sh up)");
test.use({
  viewport: { width: 1440, height: 900 },
  launchOptions: { args: pinnedSpkiArgs(process.env["ADIQ_E2E_CA"]) },
});

const out = process.env["ADIQ_E2E_DOWNLOAD_DIR"] ?? mkdtempSync(join(tmpdir(), "m2a-shots-"));

async function signIn(page: Page): Promise<void> {
  const account = await createLocalAccount(`shots-${Date.now().toString(36)}`);
  await page.goto("/settings/directories");
  await page.getByLabel("Account name").fill(account.username);
  await page.getByLabel("Password").fill(account.password);
  await page.keyboard.press("Enter");
  await expect(page.getByLabel("Authenticator code")).toBeVisible();
  // Sign-in must use a later TOTP step than the enrolment code, and at most one step ahead of the clock.
  const step = Math.floor(Date.now() / 1000 / STEP_SECONDS) + 1;
  await page.getByLabel("Authenticator code").fill(totp(account.seed, step));
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/settings\/directories/);
}

/** Opens the first object of a type from its list and returns once the page title shows. */
async function openFirst(page: Page, kind: "users" | "groups" | "computers" | "contacts") {
  await page.goto(`/directory/${kind}`);
  const link = page.locator(`a[href^="/directory/${kind}/"]`).first();
  await expect(link).toBeVisible({ timeout: 60_000 });
  await link.click();
  await expect(page).toHaveURL(new RegExp(`/directory/${kind}/[^/?]+`));
  await expect(page.getByRole("tab", { name: "History" })).toBeVisible();
}

test("M2a demo shots from the live lab server", async ({ page }) => {
  test.setTimeout(10 * 60_000);
  mkdirSync(out, { recursive: true });
  const shot = (name: string) => page.screenshot({ path: join(out, `${name}.png`) });
  await signIn(page);

  await test.step("1a directory Active, connector healthy", async () => {
    await page.goto("/settings/directories");
    await expect(page.getByText("Active", { exact: true }).first()).toBeVisible();
    await expect(page.getByRole("alert")).toHaveCount(0);
    await shot("s1-connector-directory-active");
  });

  await test.step("4a live object overview", async () => {
    await openFirst(page, "users");
    await expect(page.getByRole("tab", { name: "Overview" })).toBeVisible();
    await shot("overview");
  });

  await test.step("4d groups, computers, contacts", async () => {
    for (const kind of ["groups", "computers", "contacts"] as const) {
      await openFirst(page, kind);
      await expect(page.getByRole("tab", { name: "Attributes" })).toBeVisible();
      await shot(`s4-other-types-${kind}`);
    }
  });

  await test.step("5g mail sink view", async () => {
    test.skip(!sink, "set ADIQ_MAIL_API for the mail sink picture");
    await page.goto(`${sink ?? ""}/`);
    await expect(page.getByText(/attachment|\.csv/i).first()).toBeVisible({ timeout: 30_000 });
    await shot("s5-mail-arrives");
  });
});
