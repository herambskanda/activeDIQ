// Localisation in a real browser (ADM-007, T-1839). The e2e build registers a pseudo-translation of
// every catalogue as "de" (VITE_DIQ_PSEUDO_LOCALE, see playwright.config.ts). With a German browser
// the screens must read their text from the catalogue and format numbers and dates through Intl with
// that locale; with an English browser nothing changes.
import { expect, test, type Page } from "@playwright/test";

const EVIDENCE = "../factory/demos/evidence/T-1839";
const AS_OF = "2026-11-14T10:05:00Z";

const searchResult = {
  refine: false,
  asOf: "2026-11-14T10:05:00Z",
  groups: [
    {
      type: "users",
      count: 1,
      more: false,
      limitReached: false,
      items: [
        {
          objectId: "00000000-0000-4000-8000-000000000001",
          type: "users",
          displayName: "Ada Lovelace",
          distinguishedName: "CN=Ada Lovelace,OU=People,DC=lab,DC=test",
          domain: "lab.test",
          samAccountName: "alovelace",
          userPrincipalName: "alovelace@lab.test",
          highlights: [],
          status: [],
        },
      ],
    },
  ],
};

const column = (id: string, label: string, type = "text") => ({
  id,
  label,
  type,
  sortable: true,
  filterable: true,
  defaultVisible: true,
  choices: [],
  filterOperators: ["equals", "contains"],
});
const definition = {
  id: "usr-03",
  version: 1,
  name: "Logon activity",
  description: "Who logged on, and when",
  category: "users",
  dataset: "inventory.users",
  freshnessKind: "synced",
  alsoKnownAs: [],
  columns: [column("name", "Name")],
  exportFormats: ["csv"],
  minScheduleIntervalHours: 1,
  perDc: false,
  subjectKind: "none",
  presets: [
    {
      id: "recent",
      name: "Recently",
      meName: null,
      periodDays: 30,
      columns: ["name"],
      filters: [],
    },
  ],
};
const RUN_ID = "11111111-1111-4111-8111-111111111111";
const run = {
  id: RUN_ID,
  definitionId: "usr-03",
  definitionVersion: 1,
  presetId: "recent",
  state: "succeeded",
  asOf: AS_OF,
  createdAt: AS_OF,
  createdBy: { kind: "user", id: "u" },
  startedAt: AS_OF,
  finishedAt: AS_OF,
  expiresAt: null,
  digest: "abc",
  freshness: { state: "synced", label: "Synced", stale: [], thresholdSeconds: 3600 },
  hiddenGroups: [],
  objectsChecked: 150000,
  rowCount: 1200,
  scopeApplied: "Domain lab.test",
  parameters: {
    columns: ["name"],
    connectionIds: [],
    filters: [],
    includeReadOnlyDcs: false,
    ouExclude: [],
    ouInclude: [],
    subjects: [],
  },
  progress: { percent: 100, stage: "done" },
  skippedConnections: [],
};

async function serve(page: Page) {
  await page.route("**/api/v1/auth/csrf", (route) =>
    route.fulfill({ json: { header: "X-CSRF-Token", value: "csrf-e2e" } }),
  );
  await page.route("**/api/v1/directory/search", (route) => route.fulfill({ json: searchResult }));
  await page.route(/\/api\/v1\/reports\//, (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname.replace("/api/v1/reports", "");
    if (path === "/definitions/usr-03") return route.fulfill({ json: definition });
    if (path === "/runs" && req.method() === "POST")
      return route.fulfill({ status: 202, json: run });
    if (path.endsWith("/rows")) {
      return route.fulfill({
        json: {
          runId: RUN_ID,
          rowCount: 1200,
          page: { nextCursor: "500" },
          columns: definition.columns,
          rows: Array.from({ length: 500 }, (_, i) => ({
            rowKey: `r${i}`,
            cells: [{ kind: "ReportCellText", value: `User ${i}` }],
          })),
        },
      });
    }
    return route.fulfill({ status: 404, json: { type: "about:blank", title: "nf", status: 404 } });
  });
}

const dateTime = (locale: string) =>
  new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "short" }).format(
    new Date(AS_OF),
  );

test.describe("German browser (pseudo-translation)", () => {
  test.use({ locale: "de-DE" });

  test("user search: text from the catalogue, count through Intl, document language", async ({
    page,
  }) => {
    await serve(page);
    await page.goto("/directory/users?q=ada");
    await expect(page.locator("html")).toHaveAttribute("lang", "de");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Ûšéŕš");
    await expect(page.getByRole("status")).toHaveText("1 ûšéŕ ƒóûñð.");
    await expect(page.getByRole("searchbox", { name: "Šéáŕçĥ ûšéŕš" })).toBeVisible();
    await page.screenshot({ path: `${EVIDENCE}/user-search-de.png` });
  });

  test("report: numbers and dates render with the de locale", async ({ page }) => {
    await serve(page);
    await page.goto("/reports/usr-03?preset=recent");
    const strip = page.locator(".rp-strip");
    await expect(strip).toContainText("1.200 óƒ 150.000 çĥéçķéð");
    await expect(strip).toContainText(dateTime("de"));
    await expect(page.getByRole("status").filter({ hasText: "1.200" })).toContainText(
      "500 óƒ 1.200",
    );
    expect(dateTime("de")).not.toBe(dateTime("en"));
    await page.screenshot({ path: `${EVIDENCE}/report-de.png` });
  });
});

test.describe("English browser", () => {
  test.use({ locale: "en-US" });

  test("report: English text and en number and date formats", async ({ page }) => {
    await serve(page);
    await page.goto("/reports/usr-03?preset=recent");
    await expect(page.locator("html")).toHaveAttribute("lang", "en");
    const strip = page.locator(".rp-strip");
    await expect(strip).toContainText("1,200 of 150,000 checked");
    await expect(strip).toContainText(dateTime("en"));
  });

  test("a locale with no catalogue falls back to English", async ({ browser }) => {
    const context = await browser.newContext({ locale: "ja-JP" });
    const page = await context.newPage();
    await serve(page);
    await page.goto("/directory/users?q=ada");
    await expect(page.locator("html")).toHaveAttribute("lang", "en");
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Users");
    await context.close();
  });
});
