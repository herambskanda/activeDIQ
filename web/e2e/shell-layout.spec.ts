// Layout and focus of the shell and the report header in a real browser, at desktop, small-desktop
// and phone widths: nothing the user can open lands off screen. The API is answered by fixtures.
import { expect, test, type Locator, type Page } from "@playwright/test";

const definition = {
  id: "usr-03",
  version: 1,
  name: "Logon activity",
  description: "Who logged on, and when",
  category: "users",
  dataset: "inventory.users",
  freshnessKind: "synced",
  alsoKnownAs: [],
  columns: [
    {
      id: "name",
      label: "Name",
      type: "text",
      sortable: true,
      filterable: true,
      defaultVisible: true,
      choices: [],
      filterOperators: ["equals"],
    },
  ],
  exportFormats: ["csv", "xlsx"],
  minScheduleIntervalHours: 1,
  perDc: false,
  subjectKind: "none",
  presets: [],
};
const run = {
  id: "11111111-1111-4111-8111-111111111111",
  definitionId: "usr-03",
  definitionVersion: 1,
  state: "succeeded",
  asOf: "2026-11-01T10:00:00Z",
  createdAt: "2026-11-01T10:00:00Z",
  createdBy: { kind: "user", id: "u" },
  startedAt: "2026-11-01T10:00:00Z",
  finishedAt: "2026-11-01T10:00:00Z",
  expiresAt: null,
  digest: "abcdef0123456789abcdef",
  freshness: { state: "synced", label: "Synced just now", stale: [], thresholdSeconds: 3600 },
  hiddenGroups: [],
  objectsChecked: 10,
  rowCount: 1,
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

test.beforeEach(async ({ page }) => {
  await page.route("**/api/v1/**", (route) => {
    const path = new URL(route.request().url()).pathname.replace("/api/v1", "");
    if (path === "/auth/csrf") {
      return route.fulfill({ json: { header: "X-CSRF-Token", value: "csrf-e2e" } });
    }
    if (path === "/auth/session") {
      return route.fulfill({
        json: {
          permissions: [
            "reports.run",
            "reports.export",
            "reports.schedule",
            "connections.read",
            "notify.settings.read",
            "migration.import",
          ],
        },
      });
    }
    if (path === "/reports/definitions/usr-03") return route.fulfill({ json: definition });
    if (path === "/reports/runs") return route.fulfill({ status: 202, json: run });
    if (path === `/reports/runs/${run.id}`) return route.fulfill({ json: run });
    if (path === `/reports/runs/${run.id}/rows`) {
      return route.fulfill({
        json: {
          runId: run.id,
          rowCount: 1,
          page: { nextCursor: null },
          columns: definition.columns,
          rows: [{ rowKey: "r1", cells: [{ kind: "text", value: "Ada" }] }],
        },
      });
    }
    return route.fulfill({ json: { items: [], page: { nextCursor: null } } });
  });
});

const SIZES = [
  { width: 1440, height: 900 },
  { width: 1100, height: 700 },
  { width: 390, height: 780 },
];

async function onScreen(page: Page, panel: Locator) {
  await expect(panel).toBeVisible();
  const box = await panel.boundingBox();
  const size = page.viewportSize();
  if (!box || !size) throw new Error("nothing to measure");
  expect(box.x).toBeGreaterThanOrEqual(0);
  expect(box.x + box.width).toBeLessThanOrEqual(size.width);
  expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
    size.width,
  );
}

for (const size of SIZES) {
  test(`report header panels stay on screen at ${size.width}`, async ({ page }) => {
    await page.setViewportSize(size);
    await page.goto("/reports/usr-03");
    await page.getByRole("button", { name: "Export" }).click();
    await onScreen(page, page.locator(".diq-pop__panel--menu"));
    await page.keyboard.press("Escape");
    await page.getByRole("button", { name: /Search reports/ }).click();
    await onScreen(page, page.getByRole("dialog", { name: "Search reports" }));
  });
}

test("Settings opens beside its sub-menu, and every sub-menu link stays on screen", async ({
  page,
}) => {
  await page.setViewportSize({ width: 1100, height: 700 });
  await page.goto("/directory/users");
  await page.getByRole("link", { name: "Settings" }).click();
  const sub = page.getByRole("navigation", { name: "Settings areas" });
  await expect(sub.getByRole("link", { name: "Mail settings" })).toBeVisible();
  for (const link of await sub.getByRole("link").all()) {
    await expect(link).toBeInViewport({ ratio: 1 });
  }
});

test("the drawer takes focus, and Escape, the brand link and the palette close it", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 780 });
  await page.goto("/directory/users");
  const open = page.getByRole("button", { name: "Open menu" });
  const closed = () => expect(open).toHaveAttribute("aria-expanded", "false");
  const focusInRail = () =>
    page.evaluate(() => document.activeElement?.closest(".diq-shell__rail") !== null);

  await open.click();
  expect(await focusInRail()).toBe(true);
  await page.keyboard.press("Escape");
  await closed();
  await expect(open).toBeFocused();

  await open.click();
  await page.locator(".diq-shell__brand").click();
  await expect(page).toHaveURL(/\/$/);
  await closed();

  await open.click();
  await page.keyboard.press("Control+k");
  await page.getByRole("combobox").fill("users");
  await page.getByRole("option", { name: /Search users/ }).click();
  await expect(page).toHaveURL(/\/directory\/users$/);
  await closed();
});

test("an old /?q= bookmark opens the user search", async ({ page }) => {
  await page.goto("/?q=ada");
  await expect(page).toHaveURL(/\/directory\/users\?q=ada$/);
});

test("the mockup's address /settings/migration opens the import page", async ({ page }) => {
  await page.goto("/settings/migration");
  await expect(page).toHaveURL(/\/migration$/);
  await expect(page.getByRole("heading", { name: "ADManager Plus import" })).toBeVisible();
});
