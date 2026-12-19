// The object pages against a LIVE server on the Samba lab (M2a-F4 S7, plan section 8): no fixtures.
// Group, computer and contact: find each seeded object (lab/seed/generate.py) in the search, open it and read the
// seeded values; the group's members are compared with what samba-tool lists. History: create one user in the lab,
// wait for the sync, then edit, move and rename it with samba-tool and read each row on the page.
// lab/e2e/object-pages.sh runs the file. Skipped unless ADIQ_BASE_URL, ADIQ_E2E_SESSION and LAB_CONTAINER are set; boot as for live-user-search
// (README). ADIQ_E2E_CA pins the lab certificate. ADIQ_E2E_SYNC_MS bounds each wait (default 6 minutes, one
// incremental cadence and some; the runner allows 15, for the first full read). The user is deleted at the end. A proof run sets ADIQ_E2E_REQUIRE_LIVE=1: a
// missing variable then fails the test instead of skipping it.
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { expect, test, type BrowserContext, type Page } from "@playwright/test";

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

async function signIn(context: BrowserContext) {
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
}

/** Searches until the inventory lists the object (the first sync may still run), then opens it from its row. */
async function openFromSearch(page: Page, query: string, type: string, name: RegExp) {
  const row = page
    .getByRole("table", { name: "Search results" })
    .getByRole("row")
    .filter({ has: page.getByRole("link", { name }) })
    .filter({ has: page.getByRole("cell", { name: type, exact: true }) });
  await expect(async () => {
    await page.goto("/search");
    await page.getByRole("searchbox", { name: "Search the directory" }).fill(query);
    await expect(row).toBeVisible({ timeout: 5_000 });
  }).toPass({ timeout: syncMs, intervals: [10_000] });
  await row.getByRole("link", { name }).click();
}

/** The value beside a label in the open tab. */
const fact = (page: Page, label: string) =>
  page
    .getByRole("tabpanel")
    .locator("dt", { hasText: new RegExp(`^${label}$`) })
    .locator("xpath=following-sibling::dd[1]");

const heading = (page: Page, name: string) =>
  expect(page.getByRole("heading", { level: 1, name, exact: true })).toBeVisible();

const BASE_DN = "OU=Managed,DC=lab,DC=activediq,DC=test";

test.describe("seeded objects are found and opened", () => {
  test.beforeEach(async ({ context }) => {
    expect(missing, "set ADIQ_BASE_URL, ADIQ_E2E_SESSION, LAB_CONTAINER").toBe(false);
    test.setTimeout(2 * syncMs);
    await signIn(context);
  });

  test("group: identity, the members the directory lists, scope and type", async ({ page }) => {
    const listed = await sambaTool("group", "listmembers", "GG-Servers");
    const members = listed.stdout.split("\n").filter(Boolean).sort();
    expect(members, "the seed puts every server in GG-Servers").toContain("SRV-APP-001$");

    await openFromSearch(page, "GG-Servers", "Group", /^GG-Servers$/);
    await expect(page).toHaveURL(/\/directory\/groups\/[0-9a-f-]{36}$/);
    await heading(page, "GG-Servers");
    await expect(page.getByText("Group · GG-Servers · Global · Security")).toBeVisible();
    await expect(page.getByText(`CN=GG-Servers,OU=OrgGroups,${BASE_DN}`).first()).toBeVisible();

    const table = page.getByRole("table", { name: "Members, by name" });
    // Membership can land after the group itself on a first sync.
    await expect(async () => {
      await page.reload();
      await expect(table.getByRole("rowheader")).toHaveCount(members.length, { timeout: 5_000 });
    }).toPass({ timeout: syncMs, intervals: [10_000] });
    expect((await table.getByRole("rowheader").allTextContents()).sort()).toEqual(members);
    await expect(table.getByRole("cell", { name: "Computer", exact: true })).toHaveCount(
      members.length,
    );
    await expect(page.getByText(`Direct (${members.length})`)).toBeVisible();
    await page.screenshot({ path: `${EVIDENCE}/group-live.png`, fullPage: true });

    await page.getByRole("tab", { name: "Attributes" }).click();
    await expect(fact(page, "Scope")).toHaveText("Global");
    await expect(fact(page, "Group type")).toHaveText("Security");
  });

  test("computer: operating system, account state and container", async ({ page }) => {
    await openFromSearch(page, "SRV-APP-001", "Computer", /^SRV-APP-001\$?$/);
    await expect(page).toHaveURL(/\/directory\/computers\/[0-9a-f-]{36}$/);
    await heading(page, "SRV-APP-001");
    await expect(
      page.getByText("Computer · SRV-APP-001$ · Windows Server 2022 Standard"),
    ).toBeVisible();
    await expect(fact(page, "Operating system")).toHaveText("Windows Server 2022 Standard");
    await expect(fact(page, "Enabled")).toHaveText("Yes");
    await expect(fact(page, "Logon name")).toHaveText("SRV-APP-001$");
    await expect(fact(page, "Container")).toHaveText("Servers");
    await expect(page.getByText(`CN=SRV-APP-001,OU=Servers,${BASE_DN}`).first()).toBeVisible();
    await page.screenshot({ path: `${EVIDENCE}/computer-live.png`, fullPage: true });
  });

  test("contact: found by e-mail, with its company and a comma in its name", async ({ page }) => {
    await openFromSearch(page, "nadia.supplier@example.com", "Contact", /^Supplier, Nadia$/);
    await expect(page).toHaveURL(/\/directory\/contacts\/[0-9a-f-]{36}$/);
    await heading(page, "Supplier, Nadia");
    await expect(
      page.getByText("Contact · nadia.supplier@example.com · Example Supplies"),
    ).toBeVisible();
    await expect(fact(page, "E-mail")).toHaveText("nadia.supplier@example.com");
    await expect(fact(page, "Company")).toHaveText("Example Supplies");
    // The directory may write the comma as \, or \2C.
    await expect(
      page.getByText(/CN=Supplier(\\,|\\2C) Nadia,OU=EdgeCases,OU=Managed,DC=lab/).first(),
    ).toBeVisible();
    await page.screenshot({ path: `${EVIDENCE}/contact-live.png`, fullPage: true });
  });
});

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
  await signIn(context);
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
