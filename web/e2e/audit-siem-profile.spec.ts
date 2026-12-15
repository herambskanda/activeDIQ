// Audit activity, SIEM destinations and My profile in a real browser against the built console.
// The API is answered by fixtures declared here. Set SHOT_DIR (and SHOT_W) to also save screenshots there.
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

test.skip(!!process.env["ADIQ_BASE_URL"], "fixture suite");

const GUID = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";
const ACCOUNT = "7c0e3b3e-0000-4000-8000-000000000001";
const event = (seq: number, extra: Record<string, unknown> = {}) => ({
  seq: String(seq),
  eventId: `e-${seq}`,
  kind: "step.applied",
  at: `2026-12-0${seq}T10:00:00Z`,
  requester: { id: "tech-lena", kind: "technician" },
  via: [{ id: "console", kind: "client" }],
  component: "runner",
  operation: "modify",
  outcome: seq === 2 ? "failure" : "success",
  dc: "dc1.lab.test",
  credentialId: "cred-1",
  ...extra,
});
const siem = [
  {
    id: GUID,
    host: "siem.lab.test",
    port: 6514,
    transport: "tls",
    tlsVerified: true,
    plaintextOptIn: false,
  },
  {
    id: "4f2504e0-4f89-11d3-9a0c-0305e82c3302",
    host: "old.lab.test",
    port: 514,
    transport: "tcp",
    tlsVerified: false,
    plaintextOptIn: true,
    warning: "Events cross the network unencrypted.",
  },
];

interface Fixture {
  permissions?: string[];
  auditStatus?: number;
  siemStatus?: number;
}

async function serve(page: Page, f: Fixture = {}) {
  const requests: string[] = [];
  await page.route("**/api/v1/**", async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const path = url.pathname.replace(/^\/api\/v1/, "");
    requests.push(`${req.method()} ${path}${url.search}`);
    const json = (status: number, body: unknown) =>
      route.fulfill({
        status,
        contentType: status >= 400 ? "application/problem+json" : "application/json",
        body: JSON.stringify(body),
      });
    const problem = (status: number) =>
      json(status, { type: "about:blank", title: "Request failed", status, traceId: "trace-e2e" });
    if (path === "/auth/csrf") return json(200, { value: "csrf" });
    if (path === "/auth/session") {
      return json(200, {
        permissions: f.permissions ?? ["audit.read", "siem.destination.read"],
      });
    }
    if (path === "/account/profile") {
      return json(200, { id: ACCOUNT, displayName: "Ada Byron", language: "en" });
    }
    if (path === "/audit/events") {
      if (f.auditStatus) return problem(f.auditStatus);
      const first = url.searchParams.get("cursor") === null;
      return json(
        200,
        first
          ? {
              items: [event(1, { target: GUID, targetClass: "user", connection: "c1" }), event(2)],
              nextCursor: "next-1",
            }
          : { items: [event(3)], nextCursor: null },
      );
    }
    if (path === "/notify/siem-destinations") {
      return f.siemStatus ? problem(f.siemStatus) : json(200, { items: siem });
    }
    if (path === `/notify/siem-destinations/${GUID}`) return json(200, siem[0]);
    return problem(404);
  });
  return requests;
}

const axe = async (page: Page) => {
  const result = await new AxeBuilder({ page }).analyze();
  expect(result.violations.filter((v) => ["serious", "critical"].includes(v.impact ?? ""))).toEqual(
    [],
  );
};
const shot = async (page: Page, name: string) => {
  const dir = process.env["SHOT_DIR"];
  if (!dir) return;
  const w = Number(process.env["SHOT_W"] ?? "1440");
  await page.setViewportSize({ width: w, height: w < 600 ? 844 : 900 });
  await page.waitForTimeout(600);
  await page.screenshot({ path: `${dir}/${name}-${w}.png`, fullPage: true });
};

test("audit activity lists events, pages on request and filters by the API's filters", async ({
  page,
}) => {
  const requests = await serve(page);
  await page.goto("/audit/activity");
  await expect(page.getByRole("heading", { level: 1, name: "activeDIQ activity" })).toBeVisible();
  await expect(page.getByRole("row")).toHaveCount(3);
  await expect(page.getByRole("link", { name: GUID })).toHaveAttribute(
    "href",
    `/directory/users/${GUID}?connection=c1`,
  );
  await expect(page.getByText("2 events shown")).toBeVisible();
  await shot(page, "audit-activity");
  await axe(page);

  await page.getByRole("button", { name: "Load more" }).click();
  await expect(page.getByRole("row")).toHaveCount(4);
  await expect(page.getByText("That is the end of the audit trail.")).toBeVisible();
  expect(requests.some((r) => r.includes("cursor=next-1"))).toBe(true);

  await page.getByLabel("Domain controller").fill("dc1.lab.test");
  await page.getByLabel("Target (object GUID)").fill("nope");
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page.getByText("Enter an object GUID")).toBeVisible();
  await page.getByLabel("Target (object GUID)").fill(GUID);
  await page.getByRole("button", { name: "Apply filters" }).click();
  await expect(page).toHaveURL(/dc=dc1\.lab\.test&target=/);
  expect(requests.at(-1)).toContain(`dc=dc1.lab.test`);
  expect(requests.at(-1)).toContain(`target=${GUID}`);
});

test("audit activity is in the menu with audit.read, and hidden without it", async ({ page }) => {
  await serve(page);
  await page.goto("/audit/activity");
  await expect(page.getByRole("link", { name: "Audit activity" })).toBeVisible();
});

test("audit activity says so when the account may not read the trail", async ({ page }) => {
  await serve(page, { permissions: [], auditStatus: 403 });
  await page.goto("/audit/activity");
  await expect(page.getByText("You do not have access to the audit trail")).toBeVisible();
  await expect(page.getByRole("link", { name: "Audit activity" })).toHaveCount(0);
  await shot(page, "audit-no-access");
});

test("SIEM destinations: read-only list and detail", async ({ page }) => {
  await serve(page);
  await page.goto("/settings/integrations");
  await expect(page.getByRole("heading", { level: 1, name: "Integrations" })).toBeVisible();
  await expect(page.getByText("old.lab.test")).toBeVisible();
  await expect(page.getByText("Not verified")).toBeVisible();
  await expect(page.getByRole("main").getByRole("button")).toHaveCount(0);
  await shot(page, "siem-list");
  await axe(page);
  await page.getByRole("link", { name: "siem.lab.test" }).click();
  await expect(
    page.getByRole("heading", { level: 1, name: "SIEM destination siem.lab.test" }),
  ).toBeVisible();
  await shot(page, "siem-detail");
  await axe(page);
});

test("SIEM destinations: refused read shows no values", async ({ page }) => {
  await serve(page, { siemStatus: 403, permissions: [] });
  await page.goto("/settings/integrations");
  await expect(page.getByText("You do not have access to SIEM destinations")).toBeVisible();
});

test("My profile opens from the account menu and shows the served account", async ({ page }) => {
  await serve(page);
  await page.goto("/");
  await page.getByRole("button", { name: "Ada Byron" }).click();
  await page.getByRole("menuitem", { name: "My profile" }).click();
  await expect(page).toHaveURL(/\/me$/);
  await expect(page.getByRole("heading", { level: 1, name: "My profile" })).toBeVisible();
  await expect(page.getByText(ACCOUNT)).toBeVisible();
  await expect(page.getByText("English (en)")).toBeVisible();
  await shot(page, "me");
  await axe(page);
});
