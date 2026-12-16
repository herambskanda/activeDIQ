// The 16 reports of reports-2a 6.2, each opened in a real browser against a REAL lab-built server (M2a exit proof).
// Same boot, same environment and same sign-in as live-reports.spec.ts: skipped unless ADIQ_BASE_URL and
// ADIQ_E2E_SERVER_BIN are set (boot recipe: playwright-tooling.md section 6, with LAB_LDAPS_PORT, LAB_SVC_PASSWORD, LAB_CA),
// so normal CI skips it. Run it by name: `npx playwright test live-reports-16`.
//
// Per report it asserts: the report opens at /reports/<id>; the run ends with real rows or the documented empty
// state (a calm state panel, never an error alert); and the Export button is present when there are rows (the UI
// offers neither Export nor Schedule on a run with no rows, so the empty state is asserted instead).
// Subject reports (GRP-02, GRP-03, and GRP-04 when it asks) need a group or user picked first; the picker is driven with
//   ADIQ_E2E_SUBJECT_GROUP  group name to search (default "Domain Users")
//   ADIQ_E2E_SUBJECT_USER   user name to search (default "Administrator")
// Ids and titles are those of specRows in internal/modules/reports/library/library_test.go.
import { expect, test, type Page } from "@playwright/test";

import { createLocalAccount, nextStepCode } from "./support/lab-server";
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

const SPEC_REPORTS: readonly { readonly id: string; readonly title: string }[] = [
  { id: "usr-01", title: "Users" },
  { id: "usr-02", title: "Account expiry" },
  { id: "usr-03", title: "Logon activity" },
  { id: "usr-04", title: "Real last logon" },
  { id: "usr-05", title: "Locked-out users" },
  { id: "pwd-01", title: "Password status" },
  { id: "pwd-02", title: "Password age" },
  { id: "pwd-03", title: "Recent logon failures" },
  { id: "grp-01", title: "Groups" },
  { id: "grp-02", title: "Group members" },
  { id: "grp-03", title: "Groups for users" },
  { id: "grp-04", title: "Not in any group" },
  { id: "cmp-01", title: "Computers" },
  { id: "cmp-02", title: "Computer activity" },
  { id: "ou-01", title: "Organizational units" },
  { id: "ctc-01", title: "Contacts" },
];

async function signIn(page: Page): Promise<void> {
  const account = await createLocalAccount(`reports16-${Date.now().toString(36)}`);
  await page.goto("/reports");
  await page.getByLabel("Account name").fill(account.username);
  await page.getByLabel("Password").fill(account.password);
  await page.keyboard.press("Enter");
  await page.getByLabel("Authenticator code").fill(nextStepCode(account.seed));
  await page.keyboard.press("Enter");
  await expect(page.getByRole("button", { name: /^Search reports/ })).toBeVisible();
}

async function pickSubjectIfAsked(page: Page): Promise<void> {
  const group = page.getByText("Choose the group this report covers");
  const user = page.getByText(/Choose the user/);
  const wantsGroup = await group.isVisible();
  const wantsUser = !wantsGroup && (await user.isVisible());
  if (!wantsGroup && !wantsUser) return;
  const box = page.getByRole("combobox", { name: wantsGroup ? "Groups" : "Users" });
  await box.fill(wantsGroup ? subjectGroup : subjectUser);
  await page.getByRole("option").first().click();
  await page.getByRole("button", { name: /^Run for 1 / }).click();
}

for (const { id, title } of SPEC_REPORTS) {
  test(`${id} ${title}: opens on the lab, returns rows or the empty state, offers Export`, async ({
    page,
  }) => {
    test.setTimeout(240_000); // per-DC reports (USR-04, PWD-03) read every DC
    await signIn(page);
    await page.goto(`/reports/${id}`);
    await expect(page).toHaveURL(new RegExp(`/reports/${id}`));
    await expect(page.getByRole("heading", { level: 2 }).first()).toBeVisible();
    await pickSubjectIfAsked(page);

    const rows = page.locator("tbody tr[data-row]");
    const empty = page.locator(".diq-state:not(.diq-state--error)");
    // The run ends in rows or in a calm empty state; "expired" and "choose" panels are not an answer.
    const answered = empty.filter({ hasNotText: /Choose the|expired/i }).first();
    await expect(rows.first().or(answered)).toBeVisible({ timeout: 180_000 });
    await expect(page.locator(".diq-state--error")).toHaveCount(0);

    if ((await rows.count()) > 0) {
      await expect(page.getByRole("button", { name: "Export" })).toBeVisible();
    } else {
      await expect(empty.first()).toBeVisible(); // documented empty state: no Export offered with no rows
    }
    await page.screenshot({ path: `${EVIDENCE}/${id}.png` });
  });
}
