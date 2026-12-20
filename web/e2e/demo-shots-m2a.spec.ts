// Demo screenshots for M2a scenes 1a, 4a (live overview), 4d and 5g (factory/demos/M2a/screenshot-plan.md).
// Run it against a freshly booted lab server (only its first local account may open Settings) that has the lab
// directory (LAB_* exported before boot-lab-server.sh up) and the lab mail sink; source its env file. Skipped unless
// ADIQ_BASE_URL and ADIQ_E2E_SERVER_BIN are set. Shots hold directory rows: ADIQ_E2E_DOWNLOAD_DIR must not be a path
// that can be committed (default: a new temp directory). The 5g shot needs ADIQ_MAIL_API (Mailpit) with a mail that
// carries a CSV already in it. The lab seed has no contacts: the contact shot is taken only when
// ADIQ_E2E_CONTACT names one.
import { mkdirSync, mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { expect, test, type Page } from "@playwright/test";

import { createLocalAccount, STEP_SECONDS, totp } from "./support/lab-server";
import { pinnedSpkiArgs } from "./support/pinned-tls";

const base = process.env["ADIQ_BASE_URL"];
const bin = process.env["ADIQ_E2E_SERVER_BIN"];
const sink = process.env["ADIQ_MAIL_API"];
const contact = process.env["ADIQ_E2E_CONTACT"];
const FIRST_SYNC_MS = 15 * 60_000;

test.skip(!base || !bin, "set ADIQ_BASE_URL and ADIQ_E2E_SERVER_BIN (boot-lab-server.sh up)");
test.describe.configure({ retries: 0 }); // a second account is not tenant owner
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

type Kind = "users" | "groups" | "computers" | "contacts";

/** Opens the first object of a type that a search finds (only users have a list page), waiting for the sync. */
async function openFirst(page: Page, kind: Kind, query: string) {
  const link = page.locator(`a[href^="/directory/${kind}/"]`).first();
  await expect(async () => {
    await page.goto(`/search?q=${encodeURIComponent(query)}`);
    await expect(link).toBeVisible({ timeout: 10_000 });
  }).toPass({ timeout: FIRST_SYNC_MS, intervals: [5_000] });
  await link.click();
  await expect(page).toHaveURL(new RegExp(`/directory/${kind}/[^/?]+`));
  await expect(page.getByRole("tab", { name: "History" })).toBeVisible();
}

/** The sink's newest message with an attachment. */
async function mailWithFile(page: Page): Promise<string> {
  const res = await page.request.get(`${sink ?? ""}/api/v1/messages`);
  expect(res.ok(), `mail sink: ${res.status()}`).toBe(true);
  const { messages } = (await res.json()) as {
    messages: { ID: string; Attachments: number }[];
  };
  const id = messages.find((m) => m.Attachments > 0)?.ID;
  expect(id, "the sink holds no mail with a file: send one first").toBeDefined();
  return id ?? "";
}

test("M2a demo shots from the live lab server", async ({ page }) => {
  test.setTimeout(FIRST_SYNC_MS + 10 * 60_000);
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
    await openFirst(page, "users", "Administrator");
    await expect(page.getByRole("tab", { name: "Overview" })).toBeVisible();
    await shot("overview");
  });

  await test.step("4d groups, computers, contacts", async () => {
    const others: [Kind, string][] = [
      ["groups", "GG-Servers"],
      ["computers", "WS-"],
    ];
    if (contact) others.push(["contacts", contact]);
    else test.info().annotations.push({ type: "not shot", description: "contacts: none seeded" });
    for (const [kind, query] of others) {
      await openFirst(page, kind, query);
      await expect(page.getByRole("tab", { name: "Attributes" })).toBeVisible();
      await shot(`s4-other-types-${kind}`);
    }
  });

  await test.step("5g mail sink view", async () => {
    test.skip(!sink, "set ADIQ_MAIL_API for the mail sink picture");
    await page.goto(`${sink ?? ""}/view/${await mailWithFile(page)}`);
    await expect(page.getByText(/\.csv/i).first()).toBeVisible({ timeout: 30_000 });
    await shot("s5-mail-arrives");
  });
});
