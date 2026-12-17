// The 16 reports of reports-2a 6.2, each opened in a real browser against a REAL lab-built server (M2a exit proof).
// Same boot as live-reports.spec.ts: skipped unless ADIQ_BASE_URL and ADIQ_E2E_SERVER_BIN are set (boot recipe:
// playwright-tooling.md section 6). LAB_LDAPS_PORT, LAB_SVC_PASSWORD and LAB_CA must be exported BEFORE
// boot-lab-server.sh runs, or the server has no directory. Normal CI skips it. Run: `npx playwright test live-reports-16`.
//
// It needs a freshly booted server: only the FIRST local account is tenant owner (the only one that may export), so
// the account is made once and kept in the server's directory for a restarted worker.
// Per report it asserts, after the first sync: the report opens at /reports/<id> under its own title; the standard-tier
// seed gives it rows (Contacts may be empty: the seed has none, so "No rows match" is its documented answer); a per-DC
// report read every DC; and Export is enabled when there are rows (and absent when there are none).
// Subject reports (GRP-02, GRP-03) need a group or user picked first:
//   ADIQ_E2E_SUBJECT_GROUP  group name to search (default "Domain Users")
//   ADIQ_E2E_SUBJECT_USER   user name to search (default "Administrator")
// PWD-03 needs a failed logon in the last 7 days (the lab's seeded lockouts, or a fresh wrong-password bind).
// Ids and titles are those of specRows in internal/modules/reports/library/library_test.go.
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

import { expect, test, type Page } from "@playwright/test";

import { createLocalAccount, type LocalAccount, STEP_SECONDS, totp } from "./support/lab-server";
import { pinnedSpkiArgs } from "./support/pinned-tls";

const base = process.env["ADIQ_BASE_URL"];
const bin = process.env["ADIQ_E2E_SERVER_BIN"];
const subjectGroup = process.env["ADIQ_E2E_SUBJECT_GROUP"] ?? "Domain Users";
const subjectUser = process.env["ADIQ_E2E_SUBJECT_USER"] ?? "Administrator";
const EVIDENCE = process.env["ADIQ_E2E_EVIDENCE_DIR"] ?? "../factory/demos/evidence/M2a/reports";

test.use({ launchOptions: { args: pinnedSpkiArgs(process.env["ADIQ_E2E_CA"]) } });

test.skip(
  !base || !bin,
  "set ADIQ_BASE_URL and ADIQ_E2E_SERVER_BIN (source the boot-lab-server.sh env)",
);

const FIRST_SYNC_MS = 15 * 60_000;

const SPEC_REPORTS: readonly {
  readonly id: string;
  readonly title: string;
  readonly subject?: "group" | "user";
  readonly perDc?: true;
  readonly mayBeEmpty?: true;
}[] = [
  { id: "usr-01", title: "Users" },
  { id: "usr-02", title: "Account expiry" },
  { id: "usr-03", title: "Logon activity" },
  { id: "usr-04", title: "Real last logon", perDc: true },
  { id: "usr-05", title: "Locked-out users" },
  { id: "pwd-01", title: "Password status" },
  { id: "pwd-02", title: "Password age" },
  { id: "pwd-03", title: "Recent logon failures", perDc: true },
  { id: "grp-01", title: "Groups" },
  { id: "grp-02", title: "Group members", subject: "group" },
  { id: "grp-03", title: "Groups for users", subject: "user" },
  { id: "grp-04", title: "Not in any group" },
  { id: "cmp-01", title: "Computers" },
  { id: "cmp-02", title: "Computer activity" },
  { id: "ou-01", title: "Organizational units" },
  { id: "ctc-01", title: "Contacts", mayBeEmpty: true },
];

interface Owner {
  readonly account: LocalAccount;
  /** The last TOTP step the server accepted: it refuses that step and any before it. */
  lastStep: number;
}

const ownerFile = () => join(dirname(bin ?? ""), "reports16-owner.json");

async function owner(): Promise<Owner> {
  try {
    const saved = JSON.parse(readFileSync(ownerFile(), "utf8")) as Owner & { seed: string };
    return { ...saved, account: { ...saved.account, seed: Buffer.from(saved.seed, "base64") } };
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e;
  }
  const account = await createLocalAccount(`reports16-${Date.now().toString(36)}`);
  // Enrolment used the current step.
  return { account, lastStep: Math.floor(Date.now() / 1000 / STEP_SECONDS) };
}

async function signIn(page: Page): Promise<void> {
  const who = await owner();
  const { account } = who;
  await page.goto("/reports");
  await page.getByLabel("Account name").fill(account.username);
  await page.getByLabel("Password").fill(account.password);
  await page.keyboard.press("Enter");
  await expect(page.getByLabel("Authenticator code")).toBeVisible();
  // The server accepts at most one step ahead of the clock: wait until that step is unused.
  const next = () => Math.floor(Date.now() / 1000 / STEP_SECONDS) + 1;
  await expect.poll(() => next() > who.lastStep, { timeout: 90_000 }).toBe(true);
  who.lastStep = next();
  writeFileSync(ownerFile(), JSON.stringify({ ...who, seed: account.seed.toString("base64") }), {
    mode: 0o600,
  });
  await page.getByLabel("Authenticator code").fill(totp(account.seed, who.lastStep));
  await page.keyboard.press("Enter");
  await expect(page.getByRole("button", { name: /^Search reports/ })).toBeVisible();
}

/** A run is a snapshot, and before the first full read ends it skips the directory: run until it does not. */
async function waitForFirstSync(page: Page): Promise<void> {
  await expect(async () => {
    await page.goto("/reports/usr-01");
    await expect(page.locator("tbody tr[data-row]").first()).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText("Not synced yet", { exact: true })).toHaveCount(0);
  }).toPass({ timeout: FIRST_SYNC_MS, intervals: [10_000] });
}

async function pickSubject(page: Page, kind: "group" | "user"): Promise<void> {
  const name = kind === "group" ? subjectGroup : subjectUser;
  const box = page.getByRole("combobox", { name: kind === "group" ? "Groups" : "Users" });
  await box.fill(name);
  await page.getByRole("option").filter({ hasText: name }).first().click();
  await page.getByRole("button", { name: /^Run for 1 / }).click();
}

// 8 min: on the standard lab (one DC, about 5,000 accounts) the per-DC read did 200 accounts per 10.5 s
// (17 Dec 2026), about 4.5 min in all, and shows no row until it ends. The specs set no time limit for it.
const PER_DC_MS = 480_000;

for (const { id, title, subject, perDc, mayBeEmpty } of SPEC_REPORTS) {
  test(`${id} ${title}: opens on the lab, returns its rows, offers Export`, async ({ page }) => {
    test.setTimeout(FIRST_SYNC_MS + 5 * 60_000); // the first test waits for the sync
    await signIn(page);
    await waitForFirstSync(page);
    await page.goto(`/reports/${id}`);
    await expect(page).toHaveURL(new RegExp(`/reports/${id}`));
    await expect(page.getByRole("heading", { level: 2, name: title, exact: true })).toBeVisible();
    if (subject) await pickSubject(page, subject);

    const rows = page.locator("tbody tr[data-row]");
    const none = page.getByText("No rows match", { exact: true });
    await expect(mayBeEmpty ? rows.first().or(none) : rows.first()).toBeVisible({
      // A per-DC report asks the DC once per account and shows no row until all are read.
      timeout: perDc ? PER_DC_MS : 180_000,
    });
    await expect(page.locator(".diq-state--error")).toHaveCount(0);
    await expect(page.getByText("Not synced yet", { exact: true })).toHaveCount(0);
    if (perDc) await expect(page.getByText(/^Read from \d+ of \d+ DCs$/)).toHaveCount(0);

    const exportButton = page.getByRole("button", { name: "Export", exact: true });
    if ((await rows.count()) > 0) {
      // Not the first cell: accounts with no display name sort first and their Name is blank.
      await expect(rows.first()).toHaveText(/\S/);
      await expect(exportButton).toBeEnabled();
    } else {
      await expect(none).toBeVisible();
      await expect(exportButton).toHaveCount(0);
    }
    await page.screenshot({ path: `${EVIDENCE}/${id}.png` });
  });
}
