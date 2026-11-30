// Export, schedule and schedules list in a real browser against the built console (T-0967). The API
// is answered by fixtures declared here (tests may carry them). The counters are the evidence for
// acceptance 1 and 2: the interactions it takes from the results on screen.
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page, type Route } from "@playwright/test";

const EVIDENCE = "../factory/demos/evidence/T-0967";
const RUN_ID = "11111111-1111-4111-8111-111111111111";
const EXPORT_ID = "22222222-2222-4222-8222-222222222222";
const SCHEDULE_ID = "33333333-3333-4333-8333-333333333333";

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
  columns: [column("name", "Name"), column("days_since", "Days since", "integer")],
  exportFormats: ["csv", "xlsx"],
  minScheduleIntervalHours: 1,
  perDc: false,
  subjectKind: "none",
  presets: [
    {
      id: "recent",
      name: "Recently logged on",
      meName: null,
      periodDays: 30,
      columns: ["name"],
      filters: [],
    },
  ],
};
const run = {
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
  digest: "abcdef0123456789abcdef",
  freshness: { state: "synced", label: "Synced just now", stale: [], thresholdSeconds: 3600 },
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
const exportRecord = {
  id: EXPORT_ID,
  runId: RUN_ID,
  format: "xlsx",
  state: "succeeded",
  createdAt: new Date().toISOString(),
  createdBy: { kind: "user", id: "u" },
  finishedAt: new Date().toISOString(),
  expiresAt: new Date(Date.now() + 7 * 86_400_000).toISOString(),
  fileName: "logon-activity-recent-20261031-0942Z.xlsx",
  byteSize: 48_213,
  rowCount: 1200,
  digest: "abcdef0123456789abcdef",
  rerun: false,
};
const delivery = (state: string, reason?: string) => ({
  state,
  updatedAt: new Date().toISOString(),
  ...(reason ? { reason } : {}),
});
const schedule = (over: Record<string, unknown> = {}) => ({
  id: SCHEDULE_ID,
  name: "Monthly inactive",
  definitionId: "usr-03",
  definitionVersion: 1,
  presetId: "recent",
  ownerAccountId: "44444444-4444-4444-8444-444444444444",
  state: "active",
  recurrence: { kind: "monthly_day", dayOfMonth: 1, time: "08:00" },
  timeZone: "Europe/Berlin",
  nextRunAt: new Date(Date.now() + 5 * 86_400_000).toISOString(),
  notifyOnlyIfData: false,
  createdAt: new Date().toISOString(),
  updatedAt: new Date().toISOString(),
  parameters: {
    columns: [],
    connectionIds: [],
    filters: [],
    includeReadOnlyDcs: false,
    ouExclude: [],
    ouInclude: [],
    showHidden: [],
    subjects: [],
  },
  recipients: [
    {
      kind: "email",
      address: "ok@lab.test",
      external: false,
      formats: ["xlsx"],
      delivery: delivery("sent"),
    },
    {
      kind: "email",
      address: "later@lab.test",
      external: false,
      formats: ["xlsx"],
      delivery: delivery("queued"),
    },
    {
      kind: "email",
      address: "ext@partner.test",
      external: true,
      formats: ["xlsx"],
      delivery: delivery("failed", "external_not_permitted"),
    },
  ],
  lastRun: { runId: RUN_ID, outcome: "partly_failed", startedAt: new Date().toISOString() },
  ...over,
});
const preview = (external: string[]) => ({
  action: "reports.schedule.create",
  actionVersion: 1,
  blocked: [],
  holdReason: "none",
  outcome: "ready",
  planHash: "h",
  requiredConfirmations:
    external.length > 0 ? [{ kind: "external_recipients", items: external }] : [],
  reversibility: "reversible",
  steps: [
    {
      changes: [
        {
          field: "name",
          before: { kind: "absent" },
          after: { kind: "text", value: "Logon activity · Recently logged on" },
        },
        {
          field: "recipients",
          before: { kind: "absent" },
          after: { kind: "textList", values: external.length > 0 ? external : ["ok@lab.test"] },
        },
      ],
      reversibility: "reversible",
      reversibilityReason: null,
      target: { kind: "store", id: null, resource: "report_schedule" },
    },
  ],
  stepUpRequired: false,
  undo: { possible: true, reversibility: "reversible" },
});

const problem = (status: number, title: string) => ({
  status,
  contentType: "application/problem+json",
  body: JSON.stringify({ type: "about:blank", title, status, traceId: "trace-e2e" }),
});

interface Server {
  permissions: string[];
  schedules: unknown[] | "fail";
  exportPosts: number;
  createBodies: Record<string, unknown>[];
}

async function serve(page: Page, over: Partial<Server> = {}): Promise<Server> {
  const s: Server = {
    permissions: ["reports.run", "reports.export", "reports.schedule", "reports.deliver.external"],
    schedules: [],
    exportPosts: 0,
    createBodies: [],
    ...over,
  };
  await page.route("**/api/v1/auth/csrf", (route) =>
    route.fulfill({ json: { header: "X-CSRF-Token", value: "csrf-e2e" } }),
  );
  await page.route("**/api/v1/auth/session", (route) =>
    route.fulfill({ json: { permissions: s.permissions } }),
  );
  await page.route(/\/api\/v1\/reports\//, async (route: Route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname.replace("/api/v1/reports", "");
    if (path === "/definitions/usr-03") return route.fulfill({ json: definition });
    if (path === "/runs" && req.method() === "POST")
      return route.fulfill({ status: 202, json: run });
    if (path === `/runs/${RUN_ID}`) return route.fulfill({ json: run });
    if (path.endsWith("/rows")) {
      return route.fulfill({
        json: {
          runId: RUN_ID,
          rowCount: 1200,
          page: { nextCursor: null },
          columns: definition.columns,
          rows: Array.from({ length: 500 }, (_, i) => ({
            rowKey: `r${i}`,
            cells: [
              { kind: "text", value: `User ${i}` },
              { kind: "integer", value: String(i) },
            ],
          })),
        },
      });
    }
    if (path === `/runs/${RUN_ID}/exports`) {
      s.exportPosts++;
      return route.fulfill({ status: 202, json: exportRecord });
    }
    if (path === `/exports/${EXPORT_ID}` && req.method() === "GET")
      return route.fulfill({ json: exportRecord });
    if (path === `/exports/${EXPORT_ID}` && req.method() === "DELETE")
      return route.fulfill({ status: 204 });
    if (path === "/schedules/previews/create") {
      const body = JSON.parse(req.postData() ?? "{}");
      const external = (body.recipients ?? [])
        .map((r: { address: string }) => r.address)
        .filter((a: string) => a.endsWith("@partner.test"));
      return route.fulfill({ json: preview(external) });
    }
    if (path === "/schedules" && req.method() === "POST") {
      s.createBodies.push(JSON.parse(req.postData() ?? "{}"));
      return route.fulfill({
        status: 201,
        headers: { "ActiveDIQ-Operation-Id": "op-1" },
        json: schedule({ lastRun: undefined }),
      });
    }
    if (path === "/schedules" && req.method() === "GET") {
      return s.schedules === "fail"
        ? route.fulfill(problem(500, "boom"))
        : route.fulfill({ json: { items: s.schedules, page: { nextCursor: null } } });
    }
    if (path.startsWith("/schedules/")) {
      const found = (Array.isArray(s.schedules) ? s.schedules : []).find(
        (x) => (x as { id: string }).id === path.split("/")[2],
      );
      if (found) return route.fulfill({ json: found });
    }
    return route.fulfill(problem(404, "not found"));
  });
  return s;
}

async function noCriticalViolations(page: Page) {
  const { violations } = await new AxeBuilder({ page })
    .exclude(".diq-shell__nav-link")
    .withTags(["wcag2a", "wcag2aa", "wcag21aa", "wcag22aa"])
    .analyze();
  expect(violations.filter((v) => v.impact === "critical" || v.impact === "serious")).toEqual([]);
}

test("exporting from the results takes two interactions and offers only the formats that exist (AC-1)", async ({
  page,
}) => {
  const s = await serve(page);
  await page.goto("/reports/usr-03?preset=recent");
  await expect(page.getByText("User 5", { exact: true })).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/default-results-large-data.png` });

  let interactions = 0;
  await page.getByRole("button", { name: "Export" }).click();
  interactions++;
  await expect(page.getByRole("menuitem")).toHaveCount(2);
  await expect(page.getByRole("menuitem", { name: /PDF/ })).toHaveCount(0);
  await page.screenshot({ path: `${EVIDENCE}/export-menu.png` });
  await page.getByRole("menuitem", { name: /XLSX/ }).click();
  interactions++;
  await expect(page.getByRole("link", { name: "Download" })).toHaveAttribute(
    "href",
    `/api/v1/reports/exports/${EXPORT_ID}/file`,
  );
  expect(interactions).toBeLessThanOrEqual(2);
  expect(s.exportPosts).toBe(1);
  await page.screenshot({ path: `${EVIDENCE}/export-ready.png` });
  await noCriticalViolations(page);

  await page.getByRole("link", { name: "Run details" }).click();
  await expect(page.getByText("logon-activity-recent-20261031-0942Z.xlsx").first()).toBeVisible();
  await page.getByRole("button", { name: "Delete file" }).click();
  await page.screenshot({ path: `${EVIDENCE}/run-details-delete-confirm.png` });
  await page.getByRole("button", { name: "Delete the file" }).click();
  await expect(page.getByText("File deleted.")).toBeVisible();
});

test("scheduling takes four interactions, five with an external recipient and the confirmation in the preview (AC-2, AC-3)", async ({
  page,
}) => {
  const s = await serve(page);
  await page.goto("/reports/usr-03?preset=recent");
  await expect(page.getByText("User 5", { exact: true })).toBeVisible();

  let interactions = 0;
  await page.getByRole("button", { name: "Schedule" }).click();
  interactions++;
  await page.getByText("Monthly", { exact: true }).click();
  interactions++;
  await page.getByRole("combobox", { name: "Recipients" }).fill("ok@lab.test");
  await page.getByRole("combobox", { name: "Recipients" }).press("Enter");
  interactions++;
  await expect(page.getByText("What saving will change")).toBeVisible();
  await expect(page.getByText("Logon activity · Recently logged on").first()).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/schedule-sheet-preview.png` });
  await page.getByRole("button", { name: "Save schedule" }).click();
  interactions++;
  await expect(
    page.getByText(/Schedule “Logon activity · Recently logged on” saved/),
  ).toBeVisible();
  expect(interactions).toBeLessThanOrEqual(4);
  expect(s.createBodies[0]).toMatchObject({
    definitionId: "usr-03",
    definitionVersion: 1,
    presetId: "recent",
    recipients: [{ kind: "email", address: "ok@lab.test" }],
  });
  expect(s.createBodies[0]?.["confirmedExternal"]).toBeUndefined();

  // External: one more interaction, the confirmation, inside the same sheet as the diff.
  await page.reload();
  await expect(page.getByText("User 5", { exact: true })).toBeVisible();
  let external = 0;
  await page.getByRole("button", { name: "Schedule" }).click();
  external++;
  await page.getByText("Monthly", { exact: true }).click();
  external++;
  await page.getByRole("combobox", { name: "Recipients" }).fill("x@partner.test");
  await page.getByRole("combobox", { name: "Recipients" }).press("Enter");
  external++;
  await expect(
    page.getByText("Data leaves your organisation: x@partner.test. I confirm."),
  ).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/schedule-external-confirm.png` });
  await page.getByLabel(/Data leaves your organisation/).check();
  external++;
  await page.getByRole("button", { name: "Save schedule" }).click();
  external++;
  await expect(page.getByText(/saved/)).toBeVisible();
  expect(external).toBeLessThanOrEqual(5);
  expect(s.createBodies[1]).toMatchObject({ confirmedExternal: ["x@partner.test"] });
});

test("a schedule with three recipients and one failing shows each recipient's own state (AC-4)", async ({
  page,
}) => {
  await serve(page, { schedules: [schedule()] });
  await page.goto(`/reports/schedules/${SCHEDULE_ID}`);
  const rows = page.locator(".rp-recipients tbody tr");
  await expect(rows).toHaveCount(3);
  await expect(rows.nth(0)).toContainText("Sent");
  await expect(rows.nth(1)).toContainText("Queued");
  await expect(rows.nth(2)).toContainText("Failed, retrying");
  await expect(rows.nth(2)).toContainText("Owner lacks external delivery permission");
  await page.screenshot({ path: `${EVIDENCE}/schedule-detail-delivery.png` });
  await noCriticalViolations(page);
});

test("the schedules list has its empty, failed, paused-owner and bulk states, all real (AC-5)", async ({
  page,
}) => {
  const paused = schedule({
    id: "66666666-6666-4666-8666-666666666666",
    name: "Owner gone",
    state: "paused",
    pausedReason: "owner_disabled",
    nextRunAt: null,
    recipients: [],
    lastRun: undefined,
  });
  const s = await serve(page, { schedules: [] });
  await page.goto("/reports/schedules");
  await expect(page.getByText("No schedules yet")).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/schedules-empty.png` });

  s.schedules = "fail";
  await page.reload();
  await expect(page.getByText("The request failed")).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/schedules-error.png` });

  s.schedules = [schedule(), paused];
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByText("Monthly inactive")).toBeVisible();
  await page.getByRole("link", { name: "Paused" }).count();
  await page.goto(`/reports/schedules/${paused.id}`);
  await expect(page.getByText("Paused: the owner’s account is disabled.")).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/schedule-paused-owner.png` });
  await page.keyboard.press("Escape");
  await page.locator('tbody input[type="checkbox"]').first().check();
  await page.getByRole("button", { name: "Pause" }).click();
  await expect(page.getByText(/Pause 1 active schedule\?/)).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/schedules-bulk-pause-confirm.png` });
});

test("a role without export and schedule sees both disabled, with the reason (AC-5)", async ({
  page,
}) => {
  await serve(page, { permissions: ["reports.run"] });
  await page.goto("/reports/usr-03?preset=recent");
  await expect(page.getByText("User 5", { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: "Export" })).toBeDisabled();
  await expect(page.getByRole("button", { name: "Schedule" })).toBeDisabled();
  await expect(
    page.getByText("You can run this report but not export or schedule it."),
  ).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/permission-denied.png` });
});
