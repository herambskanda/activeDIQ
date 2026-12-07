// The first-sync wait (M1-F4 S2). The lab server fills its directory inventory by a start-up sync, so for a while
// after boot the search answers 200 with an empty list. support/first-sync.ts reloads the search page and reads the
// answer until it lists the user. The API is answered by fixtures here; the console is the shipped bundle.
//
// Run it by name from web/:  npx playwright test first-sync
// No `make ci` target runs Playwright. Skipped when ADIQ_BASE_URL is set: with it the suite would hit a live server.
import { expect, test } from "@playwright/test";

import { waitForFirstSync } from "./support/first-sync";

test.skip(!!process.env["ADIQ_BASE_URL"], "fixture suite: runs only without ADIQ_BASE_URL");

const user = {
  type: "users",
  objectId: "00000000-0000-4000-8000-000000000001",
  displayName: "Lab User",
  matchClass: "exact",
  highlights: [],
  samAccountName: "lab-user-01",
  userPrincipalName: "lab-user-01@lab.test",
  distinguishedName: "CN=Lab User,OU=Managed,DC=lab,DC=test",
  domain: "",
  status: [],
};
const answer = (items: unknown[]) => ({
  groups: [{ type: "users", items }],
  refine: false,
  asOf: "2026-12-01T10:00:00Z",
});

test.beforeEach(async ({ page }) => {
  await page.route("**/api/v1/auth/csrf", (route) =>
    route.fulfill({ json: { header: "X-CSRF-Token", value: "csrf-e2e" } }),
  );
});

test("reloads until the first sync lists the user, then returns to the empty search page", async ({
  page,
}) => {
  let calls = 0;
  await page.route("**/api/v1/directory/search", (route) => {
    calls++;
    return route.fulfill({ json: answer(calls >= 3 ? [user] : []) });
  });
  const body = await waitForFirstSync(page, "lab-user-01", { intervalMs: 100, timeoutMs: 15_000 });
  expect(body.groups.flatMap((g) => g.items).map((u) => u.samAccountName)).toEqual(["lab-user-01"]);
  expect(calls).toBe(3);
  // The page is back on the plain search page, so the next fill() sends a new request.
  await expect(page).toHaveURL(/\/directory\/users$/);
  const next = page.waitForResponse(
    (r) => r.request().method() === "POST" && r.url().includes("/api/v1/directory/search"),
  );
  await page.getByRole("searchbox", { name: "Search users" }).fill("lab-user-01");
  expect((await next).status()).toBe(200);
});

test("gives up with the last answer when the user never appears within the bound", async ({
  page,
}) => {
  await page.route("**/api/v1/directory/search", (route) => route.fulfill({ json: answer([]) }));
  await expect(
    waitForFirstSync(page, "lab-user-01", { intervalMs: 100, timeoutMs: 1_000 }),
  ).rejects.toThrow(/did not list lab-user-01/);
});

test("a search that fails stops the wait at once with the status", async ({ page }) => {
  await page.route("**/api/v1/directory/search", (route) =>
    route.fulfill({ status: 500, json: { title: "boom", status: 500 } }),
  );
  await expect(
    waitForFirstSync(page, "lab-user-01", { intervalMs: 100, timeoutMs: 15_000 }),
  ).rejects.toThrow(/answered 500/);
});
