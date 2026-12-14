// End-to-end mail proof against a REAL lab-built server and the lab mail sink (M2a-F5 S7, acceptance 20):
// the tenant owner sets the sink as the relay in Mail settings, exports a report as CSV, XLSX and PDF,
// schedules it in the schedule sheet, the schedule fires and the mail with the file arrives, and a
// password sign-in raises the AN-8 owner alert mail. No fixtures, no SQL.
//
// Two steps go through the API with the page's own session because the console has no control for them
// (gaps, not shortcuts): "run now" (runReportScheduleNow) and a schedule with an account recipient who
// gets a link instead of the file (the sheet takes e-mail addresses only, which are always attachments).
//
// Run by lab/e2e/mail-e2e.sh. Skipped unless ADIQ_BASE_URL, ADIQ_E2E_SERVER_BIN and ADIQ_MAIL_API are set.
// It must run on a freshly booted server: only the first local account becomes tenant owner.
//   ADIQ_E2E_REPORT        the library id (default "usr-03")
//   ADIQ_E2E_DOWNLOAD_DIR  where exports, attachments and screenshots are kept (directory rows: never a
//                          path that can be committed)
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { expect, test, type Page } from "@playwright/test";

import { exportEveryFormat, openReportWithRows } from "./support/export-formats";
import { createLocalAccount, STEP_SECONDS, totp, type LocalAccount } from "./support/lab-server";
import { pinnedSpkiArgs } from "./support/pinned-tls";

const base = process.env["ADIQ_BASE_URL"];
const bin = process.env["ADIQ_E2E_SERVER_BIN"];
const sink = process.env["ADIQ_MAIL_API"];
const reportId = process.env["ADIQ_E2E_REPORT"] ?? "usr-03";
const FIRST_SYNC_MS = 11 * 60_000;
const MAIL_MS = 5 * 60_000;
const OWNER = "owner@lab.test";
const RECIPIENT = "reports@lab.test";

test.use({ launchOptions: { args: pinnedSpkiArgs(process.env["ADIQ_E2E_CA"]) } });
const origin = base ?? ""; // set whenever the test runs (skip below)
test.skip(
  !base || !bin || !sink,
  "set ADIQ_BASE_URL, ADIQ_E2E_SERVER_BIN and ADIQ_MAIL_API (run lab/e2e/mail-e2e.sh)",
);

interface Mail {
  readonly ID: string;
  readonly Subject: string;
  readonly Text: string;
  readonly Attachments: readonly { readonly PartID: string; readonly FileName: string }[];
}

async function sinkGet(path: string): Promise<Response> {
  const res = await fetch(`${sink}${path}`);
  expect(res.ok, `mail sink ${path}: ${res.status}`).toBe(true);
  return res;
}

/** The newest message matching a Mailpit search, waiting for it to arrive. */
async function waitForMail(query: string): Promise<Mail> {
  let id = "";
  await expect(async () => {
    const res = await sinkGet(`/api/v1/search?query=${encodeURIComponent(query)}`);
    const found = (await res.json()) as { messages: { ID: string }[] };
    id = found.messages[0]?.ID ?? "";
    expect(id, `mail ${query}`).not.toBe("");
  }).toPass({ timeout: MAIL_MS, intervals: [3_000] });
  return (await (await sinkGet(`/api/v1/message/${id}`)).json()) as Mail;
}

// The server refuses a TOTP step at or below the last one it accepted, so sign-in and each step-up need a
// later step than the one before; it accepts at most one step ahead of the clock.
let lastStep = 0;
async function freshCode(account: LocalAccount): Promise<string> {
  const now = () => Math.floor(Date.now() / 1000 / STEP_SECONDS);
  await expect.poll(() => now() + 1 > lastStep, { timeout: 90_000 }).toBe(true);
  lastStep = now() + 1;
  return totp(account.seed, lastStep);
}

async function enterPassword(page: Page, account: LocalAccount): Promise<void> {
  await page.getByLabel("Account name").fill(account.username);
  await page.getByLabel("Password").fill(account.password);
  await page.keyboard.press("Enter");
  await expect(page.getByLabel("Authenticator code")).toBeVisible();
}

/** A state-changing API call from the signed-in page: its cookie, its origin and its CSRF token. */
async function post(page: Page, path: string, body?: unknown) {
  return page.evaluate(
    async ({ path, body }) => {
      const csrf = (await (await fetch("/api/v1/auth/csrf")).json()) as { value: string };
      const res = await fetch(`/api/v1${path}`, {
        method: "POST",
        headers: {
          "X-CSRF-Token": csrf.value,
          ...(body === undefined ? {} : { "Content-Type": "application/json" }),
        },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      return { status: res.status, text: await res.text() };
    },
    { path, body },
  );
}

test("mail set up in the console delivers a scheduled report and the owner alert (live)", async ({
  page,
  browser,
}) => {
  test.setTimeout(FIRST_SYNC_MS + 3 * MAIL_MS);
  const out = process.env["ADIQ_E2E_DOWNLOAD_DIR"] ?? mkdtempSync(join(tmpdir(), "mail-e2e-"));
  mkdirSync(out, { recursive: true });
  const shot = (name: string) => page.screenshot({ path: `${out}/${name}.png` });

  const owner = await createLocalAccount(`mail-${Date.now().toString(36)}`, OWNER);
  await page.goto("/settings/mail");
  await enterPassword(page, owner);
  await page.getByLabel("Authenticator code").fill(await freshCode(owner));
  await page.keyboard.press("Enter");

  await test.step("set the lab sink as the relay in Mail settings", async () => {
    await page.getByRole("button", { name: "Set up mail" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByLabel("Server").fill(process.env["ADIQ_MAIL_SMTP_HOST"] ?? "127.0.0.1");
    await dialog.getByLabel("Port").fill(process.env["ADIQ_MAIL_SMTP_PORT"] ?? "");
    await dialog.getByLabel("From address").fill("activediq@lab.test");
    await dialog.getByRole("combobox", { name: "Recipient domains" }).fill("lab.test");
    await dialog.getByRole("combobox", { name: "Recipient domains" }).press("Enter");
    await dialog.getByRole("button", { name: "Save", exact: true }).click();
    // Saving needs a fresh multi-factor check; a session this new may already count as one.
    const code = dialog.getByLabel("Authenticator code");
    const saved = page.getByText(/^Saved \(version \d+\)\./);
    await expect(code.or(saved)).toBeVisible();
    if (await code.isVisible()) {
      await code.fill(await freshCode(owner));
      await dialog.getByRole("button", { name: "Save", exact: true }).click();
    }
    await expect(saved).toBeVisible();
    await shot("mail-settings-saved");
  });

  await test.step("export the report as CSV, XLSX and PDF", async () => {
    await openReportWithRows(page, reportId, FIRST_SYNC_MS);
    await exportEveryFormat(page, reportId, out);
  });

  const { scheduleId, write } = await test.step("schedule the report in the sheet", async () => {
    const settings = page.waitForResponse(
      (r) => new URL(r.url()).pathname === "/api/v1/notify/settings",
    );
    await page.getByRole("button", { name: "Schedule", exact: true }).click();
    await page.getByText("Monthly", { exact: true }).click();
    await page.getByRole("combobox", { name: "Recipients" }).fill(RECIPIENT);
    await page.getByRole("combobox", { name: "Recipients" }).press("Enter");
    expect((await settings).status(), "mail settings").toBe(200);
    await expect(page.getByText("No mail server is set")).toHaveCount(0);
    await expect(page.locator(".rp-diff")).toBeVisible();
    await shot("schedule-sheet");
    const created = page.waitForResponse(
      (r) =>
        r.request().method() === "POST" &&
        new URL(r.url()).pathname === "/api/v1/reports/schedules",
    );
    await page.getByRole("button", { name: "Save schedule" }).click();
    const res = await created;
    expect(res.status(), "create schedule").toBe(201);
    await expect(page.getByText(/Schedule “.*” saved/)).toBeVisible();
    return {
      scheduleId: ((await res.json()) as { id: string }).id,
      write: res.request().postDataJSON() as Record<string, unknown>,
    };
  });

  await test.step("fire it: the mail carries the file", async () => {
    const run = await post(page, `/reports/schedules/${scheduleId}/runs`);
    expect(run.status, `run now: ${run.text}`).toBe(202);
    const mail = await waitForMail(`to:${RECIPIENT} subject:"activeDIQ report:"`);
    expect(mail.Text).toContain("Attached:");
    expect(mail.Attachments, "attachments").toHaveLength(1);
    const [file = { PartID: "", FileName: "" }] = mail.Attachments;
    const bytes = Buffer.from(
      await (await sinkGet(`/api/v1/message/${mail.ID}/part/${file.PartID}`)).arrayBuffer(),
    );
    expect(
      bytes.toString("utf8").trimEnd().split("\n").length,
      "attached CSV rows",
    ).toBeGreaterThan(1);
    writeFileSync(`${out}/mail-attachment.csv`, bytes);
    writeFileSync(
      `${out}/mail-attachment.txt`,
      `${mail.Subject}\n${file.FileName}\n\n${mail.Text}`,
    );
  });

  await test.step("a link delivery: the link in the mail downloads, only when signed in", async () => {
    const created = await post(page, "/reports/schedules", {
      ...write,
      name: "Mail proof link",
      recipients: [{ kind: "account", accountId: owner.id, formats: ["csv"], asLink: true }],
    });
    expect(created.status, `create link schedule: ${created.text}`).toBe(201);
    const linkId = (JSON.parse(created.text) as { id: string }).id;
    const run = await post(page, `/reports/schedules/${linkId}/runs`);
    expect(run.status, `run now: ${run.text}`).toBe(202);
    const mail = await waitForMail(`to:${OWNER} subject:"activeDIQ report: Mail proof link"`);
    expect(mail.Attachments).toHaveLength(0);
    const link =
      /https:\/\/\S+\/api\/v1\/reports\/exports\/[^/\s]+\/file/.exec(mail.Text)?.[0] ?? "";
    expect(link, `a file link in: ${mail.Text}`).toBeTruthy();
    expect(link.startsWith(`${origin}/`), `the link is on the public origin: ${link}`).toBe(true);
    const res = await page.request.get(link);
    expect(res.status(), "signed-in download").toBe(200);
    expect(res.headers()["content-type"] ?? "").toMatch(/^text\/csv/);
    const stranger = await browser.newContext({ baseURL: origin });
    expect((await stranger.request.get(link)).status(), "download without a session").toBe(401);
    await stranger.close();
    writeFileSync(`${out}/mail-link.txt`, `${mail.Subject}\n\n${mail.Text}`);
  });

  await test.step("the AN-8 alert reaches the owner", async () => {
    // The first sign-in's alert was queued seconds before the relay was set and has long been sent or given
    // up, so only a mail beyond those already held counts.
    const query = `to:${OWNER} subject:"break-glass password accepted"`;
    const held = async () => {
      const res = await sinkGet(`/api/v1/search?query=${encodeURIComponent(query)}`);
      return ((await res.json()) as { messages: unknown[] }).messages.length;
    };
    const before = await held();
    const context = await browser.newContext({ baseURL: origin });
    const second = await context.newPage();
    await second.goto("/reports");
    await enterPassword(second, owner); // the alert is for the accepted password
    await context.close();
    await expect.poll(held, { timeout: MAIL_MS, intervals: [3_000] }).toBeGreaterThan(before);
    const mail = await waitForMail(query);
    expect(mail.Text).toContain("The break-glass password was accepted.");
    expect(mail.Text).not.toContain(owner.password);
    writeFileSync(`${out}/mail-alert.txt`, `${mail.Subject}\n\n${mail.Text}`);
  });
});
