// Mail settings in a real browser against the built console (M2a-F5 S6). The API is answered by
// fixtures declared here (tests may carry them); the real relay and sink are proven by S7.
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

test.skip(!!process.env["ADIQ_BASE_URL"], "fixture suite");

const EVIDENCE = "../factory/demos/evidence/M2a-F5";
const configured = {
  allowedDomains: ["example.test", "corp.example.test"],
  relay: {
    host: "smtp.example.test",
    port: 587,
    security: "starttls",
    from: "activediq@example.test",
    plaintextOptIn: false,
    passwordSet: false,
  },
};

interface Fixture {
  settings: unknown;
  status?: number;
  permissions?: string[];
}

async function serve(page: Page, fixture: Fixture) {
  const writes: { path: string; body: unknown }[] = [];
  let fresh = false;
  await page.route("**/api/v1/**", async (route) => {
    const req = route.request();
    const path = new URL(req.url()).pathname.replace(/^\/api\/v1/, "");
    const json = (status: number, body: unknown) =>
      route.fulfill({
        status,
        contentType: status >= 400 ? "application/problem+json" : "application/json",
        body: JSON.stringify(body),
      });
    const problem = (status: number, type = "about:blank") =>
      json(status, { type, title: "Request failed", status, traceId: "trace-e2e" });
    if (path === "/auth/csrf") return json(200, { value: "csrf" });
    if (path === "/auth/session") {
      return json(200, {
        permissions: fixture.permissions ?? ["notify.settings.read", "notify.settings.update"],
      });
    }
    if (path === "/auth/step-up") {
      fresh = true;
      return route.fulfill({ status: 204 });
    }
    if (path === "/notify/settings" && req.method() === "GET") {
      return fixture.status ? problem(fixture.status) : json(200, fixture.settings);
    }
    if (path.startsWith("/notify/settings") && req.method() === "PUT") {
      if (!fresh) return problem(401, "/problems/step-up-required");
      writes.push({ path, body: req.postDataJSON() });
      return json(200, { version: writes.length + 1 });
    }
    return problem(404);
  });
  return writes;
}

const axe = async (page: Page) => {
  const result = await new AxeBuilder({ page }).analyze();
  expect(result.violations.filter((v) => ["serious", "critical"].includes(v.impact ?? ""))).toEqual(
    [],
  );
};

test("sets up the relay by keyboard through the step-up prompt", async ({ page }) => {
  const writes = await serve(page, { settings: { allowedDomains: [] } });
  await page.goto("/settings/mail");
  await expect(page.getByText("No mail server is set", { exact: false }).first()).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/empty.png` });
  await axe(page);

  await page.getByRole("button", { name: "Set up mail" }).press("Enter");
  const dialog = page.getByRole("dialog");
  await dialog.getByLabel("Server").fill("smtp.example.test");
  await dialog.getByLabel("From address").fill("activediq@example.test");
  await dialog.getByLabel("User name").fill("svc-mail");
  await dialog.getByLabel("Password").fill("e2e-secret-marker");
  await dialog.getByRole("combobox", { name: "Recipient domains" }).fill("example.test");
  await dialog.getByRole("combobox", { name: "Recipient domains" }).press("Enter");
  await axe(page);
  await dialog.getByRole("button", { name: "Save" }).press("Enter");

  await dialog.getByLabel("Authenticator code").fill("123456");
  expect(writes).toHaveLength(0);
  await page.screenshot({ path: `${EVIDENCE}/step-up.png` });
  await dialog.getByRole("button", { name: "Save" }).press("Enter");

  await expect(page.getByText("Saved (version 3).")).toBeVisible();
  await expect(dialog).toBeHidden();
  expect(writes).toEqual([
    {
      path: "/notify/settings",
      body: {
        allowedDomains: ["example.test"],
        relay: {
          host: "smtp.example.test",
          security: "starttls",
          from: "activediq@example.test",
          plaintextOptIn: false,
        },
      },
    },
    {
      path: "/notify/settings/credentials",
      body: { username: "svc-mail", password: "e2e-secret-marker" },
    },
  ]);
});

test("shows the stored settings; Escape closes the drawer and returns focus", async ({ page }) => {
  await serve(page, { settings: configured });
  await page.goto("/settings/mail");
  await expect(page.getByText("smtp.example.test")).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/default.png` });
  await axe(page);
  const edit = page.getByRole("button", { name: "Edit" });
  await edit.press("Enter");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("dialog")).toBeHidden();
  await expect(edit).toBeFocused();
});

test("is read-only without the update permission", async ({ page }) => {
  await serve(page, { settings: configured, permissions: ["notify.settings.read"] });
  await page.goto("/settings/mail");
  await expect(page.getByText("Only the tenant owner can change these settings.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Edit" })).toHaveCount(0);
  await page.screenshot({ path: `${EVIDENCE}/read-only.png` });
});

test("shows no values when reading is refused", async ({ page }) => {
  await serve(page, { settings: configured, status: 403, permissions: [] });
  await page.goto("/settings/mail");
  await expect(page.getByText("You do not have access to mail settings")).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/forbidden.png` });
});

test("shows the trace ID and Try again on a load error", async ({ page }) => {
  await serve(page, { settings: configured, status: 500 });
  await page.goto("/settings/mail");
  await expect(page.getByText("trace-e2e")).toBeVisible();
  await expect(page.getByRole("button", { name: "Try again" })).toBeVisible();
  await page.screenshot({ path: `${EVIDENCE}/error.png` });
});
