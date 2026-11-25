// T-1501: per-DC coverage, unreachable DCs and the '(at least)' header, rendered. Based on the QA fixture run.
// The reports console in a real browser against the built console (T-0966). The API is answered by
// fixtures declared here (tests may carry them); the console is the shipped bundle. The real
// server cannot serve the library yet (B5, 501), so this is the evidence for the screens.
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page, type Route } from "@playwright/test";

const EVIDENCE = "test-results/T-1501";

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
const svcFilter = {
  kind: "ReportFilterConditionView",
  column: "probable_service_account",
  operator: "equals",
  values: [{ kind: "ReportValueBoolean", value: false }],
};
const definition = {
  id: "usr-03",
  version: 1,
  name: "Logon activity",
  description: "Who logged on, and when",
  category: "users",
  dataset: "inventory.users",
  freshnessKind: "synced",
  alsoKnownAs: [{ meName: "Recently Logged on Users", presetId: "recent" }],
  columns: [column("name", "Name"), column("days_since", "Days since", "integer")],
  exportFormats: ["csv"],
  minScheduleIntervalHours: 1,
  perDc: false,
  subjectKind: "none",
  presets: [
    {
      id: "inactive",
      name: "Inactive 90 days",
      meName: null,
      periodDays: 90,
      columns: ["name"],
      filters: [svcFilter],
    },
    {
      id: "recent",
      name: "Recently logged on",
      meName: "Recently Logged on Users",
      periodDays: 30,
      columns: ["name"],
      filters: [],
    },
  ],
};
const RUN_ID = "11111111-1111-4111-8111-111111111111";
const run = (over: Record<string, unknown> = {}) => ({
  id: RUN_ID,
  definitionId: "usr-03",
  definitionVersion: 1,
  presetId: "recent",
  state: "succeeded",
  asOf: new Date(Date.now() - 60_000).toISOString(),
  createdAt: new Date().toISOString(),
  createdBy: { kind: "user", id: "u" },
  startedAt: new Date().toISOString(),
  finishedAt: new Date().toISOString(),
  expiresAt: null,
  digest: "abc",
  freshness: { state: "synced", label: "Synced just now", stale: [], thresholdSeconds: 3600 },
  hiddenGroups: [],
  objectsChecked: 150000,
  rowCount: 1200,
  scopeApplied: "Domain lab.test",
  parameters: {
    columns: ["name", "days_since"],
    connectionIds: [],
    filters: [],
    includeReadOnlyDcs: false,
    ouExclude: [],
    ouInclude: [],
    subjects: [],
  },
  progress: { percent: 100, stage: "done" },
  skippedConnections: [],
  ...over,
});

const problem = (status: number, title: string, code?: string) => ({
  status,
  contentType: "application/problem+json",
  body: JSON.stringify({
    type: "about:blank",
    title,
    status,
    traceId: "trace-e2e",
    ...(code ? { code } : {}),
  }),
});

interface Server {
  runPosts: number;
  runBodies: unknown[];
  /** Hold the run start until released, to show the loading state. */
  gate?: Promise<void>;
  runOver: Record<string, unknown>;
  totalRows: number;
  forbidden: boolean;
  /** Answer rows with this instead of a page. */
  rowsFailure?: ReturnType<typeof problem>;
}

const ROWS_PAGE = 500;

/** Fixture API for the reports endpoints; returns the state the test inspects and tweaks. */
async function serve(page: Page, over: Partial<Server> = {}): Promise<Server> {
  const s: Server = {
    runPosts: 0,
    runBodies: [],
    runOver: {},
    totalRows: 1200,
    forbidden: false,
    ...over,
  };
  await page.route(/\/api\/v1\/reports\//, async (route: Route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname.replace("/api/v1/reports", "");
    if (s.forbidden) return route.fulfill(problem(403, "Forbidden"));
    if (path === "/definitions") {
      const q = (url.searchParams.get("q") ?? "").toLowerCase();
      const hit =
        !q ||
        definition.name.toLowerCase().includes(q) ||
        definition.alsoKnownAs.some((a) => a.meName.toLowerCase().includes(q));
      return route.fulfill({
        json: { items: hit ? [definition] : [], page: { nextCursor: null } },
      });
    }
    if (path === "/definitions/usr-03") return route.fulfill({ json: definition });
    if (path === "/runs" && req.method() === "POST") {
      s.runPosts++;
      const body = JSON.parse(req.postData() ?? "{}");
      s.runBodies.push(body);
      // The run records the conditions it applied: the preset's, or the ones the request sent.
      const filters = body.parameters?.filters ?? (body.presetId === "inactive" ? [svcFilter] : []);
      if (s.gate) await s.gate;
      return route.fulfill({
        status: 202,
        json: run({
          rowCount: s.totalRows,
          parameters: { ...run().parameters, filters },
          // The server counts what the preset's filter left out.
          hiddenGroups: filters.some((f: { column?: string }) => f.column === svcFilter.column)
            ? [
                {
                  id: "service_accounts",
                  label: "probable service accounts",
                  count: 13,
                  locked: false,
                },
              ]
            : [],
          ...s.runOver,
        }),
      });
    }
    if (path.endsWith("/retry")) return route.fulfill({ status: 202, json: run() });
    if (path.endsWith("/rows")) {
      if (s.rowsFailure) return route.fulfill(s.rowsFailure);
      const start = Number(url.searchParams.get("cursor") ?? "0");
      const n = Math.max(0, Math.min(ROWS_PAGE, s.totalRows - start));
      const next = start + n < s.totalRows ? String(start + n) : null;
      return route.fulfill({
        json: {
          runId: RUN_ID,
          rowCount: s.totalRows,
          page: { nextCursor: next },
          columns: (s.runOver as { __cols?: unknown[] }).__cols ?? definition.columns,
          rows: Array.from({ length: n }, (_, i) => ({
            rowKey: `r${start + i}`,
            cells: [
              { kind: "text", value: `User ${start + i}` },
              { kind: "integer", value: String(start + i) },
            ],
          })),
        },
      });
    }
    return route.fulfill(problem(404, "not found"));
  });
  return s;
}

// The console checks for a session before it shows any screen; these tests are signed in.
test.beforeEach(async ({ page }) => {
  await page.route("**/api/v1/auth/csrf", (route) =>
    route.fulfill({ json: { header: "X-CSRF-Token", value: "csrf-e2e" } }),
  );
});

async function noCriticalViolations(page: Page) {
  const { violations } = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(violations.filter((v) => v.impact === "critical" || v.impact === "serious")).toEqual([]);
}
const cols = [column("name", "Name"), column("days_since", "Last logon (at least)", "integer")];
const cov = (answered: number, unreachable: { dc: string; error: string }[]) => ({
  dcsInScope: 3,
  dcsAnswered: answered,
  complete: answered === 3,
  label: "x",
  unreachable,
});
const perdc = { state: "per_dc_read", label: "Read from DCs", stale: [], thresholdSeconds: 3600 };

test("AC1: one DC down", async ({ page }) => {
  await serve(page, {
    runOver: {
      __cols: cols,
      freshness: perdc,
      coverage: cov(2, [{ dc: "dc2.lab.test", error: "timeout" }]),
    },
  });
  await page.goto("/reports/usr-03?preset=recent");
  await expect(page.getByText("Read from 2 of 3 DCs")).toBeVisible();
  await expect(page.getByRole("list", { name: "Unreachable DCs" })).toContainText("dc2.lab.test");
  await expect(page.getByRole("list", { name: "Unreachable DCs" })).toContainText("timeout");
  await expect(page.getByText("Last logon (at least)").first()).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/ac1-one-dc-down.png` });
  await noCriticalViolations(page);
});
test("two DCs down + unicode/html name", async ({ page }) => {
  await serve(page, {
    runOver: {
      __cols: cols,
      freshness: perdc,
      coverage: cov(1, [
        { dc: "dc2.lab.test", error: "timeout" },
        { dc: "<script>alert(1)</script>-dç.例え.test", error: "connection_refused" },
      ]),
    },
  });
  await page.goto("/reports/usr-03?preset=recent");
  await expect(page.getByText("Read from 1 of 3 DCs")).toBeVisible();
  await expect(page.getByRole("list", { name: "Unreachable DCs" }).locator("li")).toHaveCount(2);
  await page.screenshot({ path: `${EVIDENCE}/ac1-two-dcs-down-html.png` });
});
test("all answered: no banner, no list", async ({ page }) => {
  await serve(page, {
    runOver: {
      __cols: [column("name", "Name"), column("days_since", "Last logon", "integer")],
      freshness: perdc,
      coverage: cov(3, []),
    },
  });
  await page.goto("/reports/usr-03?preset=recent");
  await expect(page.getByText("User 0").first()).toBeVisible();
  await expect(page.getByText(/Read from \d of/)).toHaveCount(0);
  await page.screenshot({ path: `${EVIDENCE}/complete-no-banner.png` });
});
test("narrow window", async ({ page }) => {
  await page.setViewportSize({ width: 600, height: 800 });
  await serve(page, {
    runOver: {
      __cols: cols,
      freshness: perdc,
      coverage: cov(2, [{ dc: "dc2.lab.test", error: "timeout" }]),
    },
  });
  await page.goto("/reports/usr-03?preset=recent");
  await expect(page.getByText("Read from 2 of 3 DCs")).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/narrow.png` });
});
test("the (at least) header is fully visible, not truncated", async ({ page }) => {
  await page.setViewportSize({ width: 1920, height: 1000 });
  await serve(page, {
    runOver: {
      __cols: cols,
      freshness: perdc,
      coverage: cov(2, [{ dc: "dc2.lab.test", error: "timeout" }]),
    },
  });
  await page.goto("/reports/usr-03?preset=recent");
  const h = page.locator(".diq-grid__label", { hasText: "Last logon (at least)" }).first();
  await expect(h).toBeAttached();
  // Rendered, not DOM text: an ellipsis-truncated label overflows its box.
  const fits = await h.evaluate((e) => {
    const r = document.createRange();
    r.selectNodeContents(e);
    const th = e.closest("th");
    const text = r.getBoundingClientRect();
    const box = (th ?? e).getBoundingClientRect();
    // The label's text must end inside its header cell (the cell clips with an ellipsis otherwise).
    return (
      text.width > 0 && text.right <= box.right - parseFloat(getComputedStyle(th ?? e).paddingRight)
    );
  });
  expect(fits).toBe(true);
  await page.screenshot({ path: `${EVIDENCE}/header-1920.png` });
});
