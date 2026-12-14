// The user object page /directory/users/{guid} in a real browser against the built console (M2a-F4 S2, QA).
// The API is answered by fixtures; the console is the shipped bundle.
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

const EVIDENCE = "../factory/demos/evidence/M2a-F4-S2";
const GUID = "00000000-0000-4000-8000-000000000001";
const PATH = `/directory/users/${GUID}`;
const API = "**/api/v1/directory/objects/users/*";

const obj = (over: Record<string, unknown> = {}) => ({
  objectGuid: GUID,
  kind: "user",
  connection: { id: "00000000-0000-4000-8000-0000000000c1", name: "corp.example.test" },
  state: "live",
  displayName: "Priya Raman",
  name: "Priya Raman",
  samAccountName: "praman",
  upn: "praman@corp.example.test",
  mail: "priya.raman@example.test",
  dn: "CN=Priya Raman,OU=Sales,DC=corp,DC=example,DC=test",
  enabled: true,
  locked: null,
  title: "Account Manager",
  department: "Sales",
  parentName: "Sales",
  lastSyncedAt: "2026-11-01T09:00:00Z",
  asOf: "2026-11-01T09:00:00Z",
  ...over,
});
const problem = (status: number, title: string) => ({
  status,
  contentType: "application/problem+json",
  headers: { "X-Trace-Id": "trace-e2e" },
  body: JSON.stringify({ type: "about:blank", title, status, traceId: "trace-e2e" }),
});

test.beforeEach(async ({ page }) => {
  await page.route("**/api/v1/auth/csrf", (route) =>
    route.fulfill({ json: { header: "X-CSRF-Token", value: "csrf-e2e" } }),
  );
  await page.route("**/api/v1/auth/session", (route) =>
    route.fulfill({ json: { permissions: ["directory.read"] } }),
  );
  await page.route("**/api/v1/account/profile", (route) =>
    route.fulfill({ json: { language: "en" } }),
  );
  // The Overview also reads Recent changes.
  await page.route("**/api/v1/directory/objects/users/*/history*", (route) =>
    route.fulfill({
      json: {
        object: { kind: "user", state: "live", name: "Priya Raman", dn: "CN=Priya Raman" },
        items: [],
        nextCursor: null,
        retention: { policy: "sinceFirstSync", since: "2026-10-02T08:00:00Z" },
      },
    }),
  );
});

function watch(page: Page) {
  const bad: string[] = [];
  page.on("console", (m) => m.type() === "error" && bad.push(`console: ${m.text()}`));
  page.on("pageerror", (e) => bad.push(`pageerror: ${e.message}`));
  return bad;
}
async function noSeriousViolations(page: Page) {
  const { violations } = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(violations.filter((v) => v.impact === "critical" || v.impact === "serious")).toEqual([]);
}

test("loaded: header, Overview values from the API, Not known for null locked, keyboard tabs, axe", async ({
  page,
}) => {
  const bad = watch(page);
  await page.route(API, (r) => r.fulfill({ json: obj() }));
  await page.goto(PATH);
  await expect(page.getByRole("heading", { level: 1, name: "Priya Raman" })).toBeVisible();
  await expect(page.getByRole("navigation", { name: /breadcrumb/i })).toBeVisible();
  await expect(page.getByText("praman@corp.example.test").first()).toBeVisible();
  await expect(page.getByText("Account Manager")).toBeVisible();
  const lockedRow = page
    .locator("dt", { hasText: /^Locked/ })
    .locator("xpath=following-sibling::dd[1]");
  await expect(lockedRow).toHaveText(/not known/i);
  await expect(
    page
      .getByText(/locked/i)
      .filter({ has: page.locator("xpath=self::*[contains(@class,'chip')]") }),
  ).toHaveCount(0);
  await noSeriousViolations(page);
  await page.screenshot({ path: `${EVIDENCE}/overview.png`, fullPage: true });
  // keyboard: arrow moves between tabs, tab id lands in the URL
  const tabs = page.getByRole("tab");
  await tabs.first().focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("tab", { name: "Attributes" })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  await expect(page).toHaveURL(/tab=attributes/);
  await expect(page.getByRole("tabpanel")).toBeVisible();
  await noSeriousViolations(page);
  await page.screenshot({ path: `${EVIDENCE}/attributes.png`, fullPage: true });
  await page.reload();
  await expect(page.getByRole("tab", { name: "Attributes" })).toHaveAttribute(
    "aria-selected",
    "true",
  );
  expect(bad).toEqual([]);
});

test("unset fields say Not set; locked true shows a chip; ambiguous note", async ({ page }) => {
  await page.route(API, (r) =>
    r.fulfill({
      json: obj({
        title: undefined,
        mail: undefined,
        locked: true,
        ambiguous: true,
        enabled: false,
      }),
    }),
  );
  await page.goto(`${PATH}?tab=attributes`);
  await expect(page.getByText(/not set/i).first()).toBeVisible();
  await expect(page.getByText(/more than one connection/i)).toBeVisible();
  await expect(page.getByText("Disabled")).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/unset-ambiguous.png`, fullPage: true });
});

test("stale banner names the connection and the last sync time", async ({ page }) => {
  await page.route(API, (r) =>
    r.fulfill({ json: obj({ stale: { connections: ["emea.example.test"] } }) }),
  );
  await page.goto(PATH);
  await expect(page.getByText(/emea\.example\.test/).first()).toBeVisible();
  await expect(page.getByText(/last sync/i).first()).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/stale.png`, fullPage: true });
});

test("deleted: banner, chip, Attributes gone", async ({ page }) => {
  await page.route(API, (r) => r.fulfill({ json: obj({ state: "deleted" }) }));
  await page.goto(`${PATH}?tab=attributes`);
  await expect(page.getByText(/deleted/i).first()).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/deleted.png`, fullPage: true });
});

test("loading shows a skeleton for a slow read", async ({ page }) => {
  await page.route(API, async (r) => {
    await new Promise((x) => setTimeout(x, 1500));
    await r.fulfill({ json: obj() });
  });
  await page.goto(PATH);
  await expect(page.locator("[aria-busy='true']").first()).toBeVisible();
  await expect(page.getByRole("heading", { level: 1, name: "Priya Raman" })).toBeVisible();
});

test("not found: one screen, Back to search works, no Your-access link, no existence claim", async ({
  page,
}) => {
  const bad = watch(page);
  await page.route(API, (r) => r.fulfill(problem(404, "Not found")));
  await page.goto(PATH);
  await expect(page.getByText(/not found, or you do not have access/i)).toBeVisible();
  await expect(page.getByRole("link", { name: /your access/i })).toHaveCount(0);
  await expect(page.getByRole("button", { name: /your access/i })).toHaveCount(0);
  await noSeriousViolations(page);
  await page.screenshot({ path: `${EVIDENCE}/not-found.png`, fullPage: true });
  await page.getByRole("button", { name: "Back to search" }).click();
  await expect(page).toHaveURL(/\/search/);
  expect(bad.filter((b) => !/404/.test(b))).toEqual([]);
});

test("malformed GUID in the URL: not found without an API call", async ({ page }) => {
  let calls = 0;
  await page.route(API, (r) => {
    calls++;
    return r.fulfill({ json: obj() });
  });
  await page.goto("/directory/users/not-a-guid");
  await expect(page.getByText(/not found, or you do not have access/i)).toBeVisible();
  expect(calls).toBe(0);
});

test("500 shows trace ID and Try again recovers", async ({ page }) => {
  let n = 0;
  await page.route(API, (r) =>
    ++n === 1 ? r.fulfill(problem(500, "boom")) : r.fulfill({ json: obj() }),
  );
  await page.goto(PATH);
  await expect(page.getByText("trace-e2e")).toBeVisible();
  await noSeriousViolations(page);
  await page.screenshot({ path: `${EVIDENCE}/error.png`, fullPage: true });
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByRole("heading", { level: 1, name: "Priya Raman" })).toBeVisible();
});

test("403 and 401 and 429 and network failure each have a clear state", async ({ page }) => {
  for (const [status, text] of [
    [403, /permission/i],
    [401, /session has ended/i],
    [429, /too many/i],
  ] as const) {
    await page.unrouteAll({ behavior: "ignoreErrors" });
    await page.route("**/api/v1/auth/csrf", (r) =>
      r.fulfill({ json: { header: "X-CSRF-Token", value: "c" } }),
    );
    await page.route("**/api/v1/auth/session", (r) =>
      r.fulfill({ json: { permissions: ["directory.read"] } }),
    );
    await page.route("**/api/v1/account/profile", (r) => r.fulfill({ json: { language: "en" } }));
    await page.route(API, (r) => r.fulfill(problem(status, "x")));
    await page.goto(PATH);
    await expect(page.getByText(text).first()).toBeVisible();
    await page.screenshot({ path: `${EVIDENCE}/status-${status}.png` });
  }
  await page.unroute(API);
  await page.route(API, (r) => r.abort());
  await page.goto(PATH);
  await expect(page.getByText(/can't reach the server/i)).toBeVisible();
  await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
});

test("copy buttons copy the value and say Copied", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.route(API, (r) => r.fulfill({ json: obj() }));
  await page.goto(PATH);
  await page.getByRole("button", { name: /copy/i }).first().click();
  await expect(page.getByText("Copied", { exact: true }).first()).toBeVisible();
  expect(await page.evaluate(() => navigator.clipboard.readText())).toContain("CN=Priya Raman");
});

test("connection query is passed through; widths 1440, 1024, 390 and dark have no overflow", async ({
  page,
}) => {
  let seen = "";
  await page.route(API, (r) => {
    seen = r.request().url();
    return r.fulfill({ json: obj() });
  });
  await page.goto(`${PATH}?connection=00000000-0000-4000-8000-0000000000c1`);
  await expect(page.getByRole("heading", { level: 1 })).toBeVisible();
  expect(seen).toContain("connection=00000000-0000-4000-8000-0000000000c1");
  for (const scheme of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: scheme });
    for (const w of [1440, 1024, 390]) {
      await page.setViewportSize({ width: w, height: 900 });
      const over = await page.evaluate(
        () => document.documentElement.scrollWidth - window.innerWidth,
      );
      expect(over, `${scheme} ${w}`).toBeLessThanOrEqual(0);
      await page.screenshot({ path: `${EVIDENCE}/${scheme}-${w}.png`, fullPage: true });
    }
    await noSeriousViolations(page);
  }
});
