// The console navigation in a real browser against the built console (T-1082). The session API is
// answered by fixtures here; the console is the shipped bundle. AC-42: the Reports entry shows only
// with reports.run.
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

const EVIDENCE = "../factory/demos/evidence/T-1082";

async function signedIn(page: Page, permissions: string[] | "fail") {
  await page.route("**/api/v1/auth/csrf", (route) =>
    route.fulfill({ json: { header: "X-CSRF-Token", value: "csrf-e2e" } }),
  );
  await page.route("**/api/v1/auth/session", (route) =>
    permissions === "fail"
      ? route.fulfill({
          status: 500,
          contentType: "application/problem+json",
          body: JSON.stringify({ type: "about:blank", title: "Internal", status: 500 }),
        })
      : route.fulfill({ json: { permissions } }),
  );
  await page.route("**/api/v1/directory/search", (route) =>
    route.fulfill({
      json: { groups: [{ type: "users", items: [] }], refine: false, asOf: "2026-11-01T10:00:00Z" },
    }),
  );
  await page.route(/\/api\/v1\/reports\//, (route) =>
    route.fulfill({ json: { items: [], page: { nextCursor: null } } }),
  );
}

test("with reports.run the Reports entry opens /reports (AC-42)", async ({ page }) => {
  await signedIn(page, ["reports.run"]);
  await page.goto("/directory/users");
  const nav = page.getByRole("navigation", { name: "Main" });
  await expect(nav.getByRole("link", { name: "Users", exact: true })).toBeVisible();
  await nav.getByRole("link", { name: "Reports" }).click();
  await expect(page).toHaveURL(/\/reports$/);
  await expect(nav.getByRole("link", { name: "Reports" })).toHaveAttribute("aria-current", "page");
  await page.screenshot({ path: `${EVIDENCE}/reports-entry-shown.png` });
  const { violations } = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(violations.filter((v) => v.impact === "critical" || v.impact === "serious")).toEqual([]);
  await page.goBack();
  await expect(page).toHaveURL(/\/directory\/users$/);
});

test("without reports.run there is no Reports entry (AC-42)", async ({ page }) => {
  await signedIn(page, ["directory.read"]);
  await page.goto("/directory/users");
  const nav = page.getByRole("navigation", { name: "Main" });
  await expect(nav.getByRole("link", { name: "Users", exact: true })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Reports" })).toHaveCount(0);
  await page.screenshot({ path: `${EVIDENCE}/reports-entry-hidden.png` });
});

test("when the permissions cannot be read the Reports entry stays hidden", async ({ page }) => {
  await signedIn(page, "fail");
  await page.goto("/directory/users");
  const nav = page.getByRole("navigation", { name: "Main" });
  await expect(nav.getByRole("link", { name: "Users", exact: true })).toBeVisible();
  await expect(nav.getByRole("link", { name: "Reports" })).toHaveCount(0);
});
