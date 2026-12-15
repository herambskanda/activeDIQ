// M2a-F3 S7 (A11): on a PRODUCTION build (no lab bootstrap, no fixtures, no SQL) an admin adds a directory on the
// screen, enrols a real connector with the one-time token, verifies, activates, finds a Samba user and runs a
// report. Also: a wrong or reused token is refused, an unverified connection does not activate, and a second
// administrator with no grant sees nothing. lab/prod-add-directory.sh boots everything and runs this file.
// No trace or video: either would hold the token and passwords. The API transcript redacts the token.
import { type ChildProcess, spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { closeSync, openSync, readFileSync, writeFileSync } from "node:fs";

import { expect as baseExpect, type Locator, type Page, test } from "@playwright/test";

import { waitForFirstSync } from "./support/first-sync";
import { createLocalAccount, type LocalAccount, STEP_SECONDS, totp } from "./support/lab-server";
import { pinnedSpkiArgs } from "./support/pinned-tls";

// A real server on a loaded lab host: one commit can outlast Playwright's 5 s default (the authenticator step did).
const expect = baseExpect.configure({ timeout: 60_000 });

const env = (name: string): string => process.env[name] ?? "";
const connectorBin = env("ADIQ_PROD_CONNECTOR_BIN");
const connectorDir = env("ADIQ_PROD_CONNECTOR_DIR");
const sam = env("ADIQ_PROD_USER_SAM");
const evidence = env("ADIQ_E2E_EVIDENCE_DIR");

test.skip(!connectorBin, "run through lab/prod-add-directory.sh");
test.use({
  trace: "off",
  video: "off",
  launchOptions: { args: pinnedSpkiArgs(process.env["ADIQ_E2E_CA"]) },
});

// The server refuses a code step at or below the last it accepted and accepts at most one step ahead.
const usedSteps = new Map<string, number>();
const nowStep = () => Math.floor(Date.now() / 1000 / STEP_SECONDS);
async function freshCode(page: Page, account: LocalAccount): Promise<string> {
  const last = usedSteps.get(account.id) ?? 0;
  while (nowStep() + 1 <= last) await page.waitForTimeout(1_000);
  usedSteps.set(account.id, nowStep() + 1);
  return totp(account.seed, nowStep() + 1);
}

async function signIn(page: Page, account: LocalAccount, path: string): Promise<void> {
  await page.goto(path);
  await page.getByLabel("Account name").fill(account.username);
  await page.getByLabel("Password").fill(account.password);
  await page.keyboard.press("Enter");
  await page.getByLabel("Authenticator code").fill(await freshCode(page, account));
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(new RegExp(`${path}$`));
}

/** Presses a button; when the server asks for a fresh step-up, enters a code and presses it again. */
async function press(
  page: Page,
  account: LocalAccount,
  button: Locator,
  done: Locator,
): Promise<void> {
  await button.click();
  const code = page.getByLabel("Verification code");
  await expect(done.or(code).first()).toBeVisible({ timeout: 90_000 });
  if (await code.isVisible()) {
    await code.fill(await freshCode(page, account));
    await button.click();
    await expect(done).toBeVisible({ timeout: 90_000 });
  }
}

interface Answer {
  status: number;
  body: string;
}

/** An API call with the page's own session, as the console makes it. */
function call(page: Page, method: "GET" | "POST", path: string, body?: unknown): Promise<Answer> {
  return page.evaluate(
    async ({ method, path, body, key }) => {
      const headers: Record<string, string> = {};
      if (method === "POST") {
        const csrf = (await (await fetch("/api/v1/auth/csrf")).json()) as {
          header: string;
          value: string;
        };
        headers[csrf.header] = csrf.value;
        headers["Idempotency-Key"] = key;
        if (body !== undefined) headers["Content-Type"] = "application/json";
      }
      const res = await fetch(`/api/v1${path}`, {
        method,
        headers,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      return { status: res.status, body: await res.text() };
    },
    { method, path, body, key: randomUUID() },
  );
}

function connectorConfig(name: string, connectionId: string): string {
  const file = `${connectorDir}/${name}.json`;
  writeFileSync(
    file,
    JSON.stringify({
      connection_id: connectionId,
      enrollment_dir: `${connectorDir}/enrol-${name}`,
      data_dir: `${connectorDir}/data-${name}`,
      servers: [env("ADIQ_PROD_DC")],
      server_name: "dc1.lab.activediq.test",
      ca_file: `${connectorDir}/dc-ca.pem`,
      kerberos: {
        principal: "svc-activediq",
        realm: "LAB.ACTIVEDIQ.TEST",
        keytab_file: `${connectorDir}/svc.keytab`,
        kdcs: [env("ADIQ_PROD_KDC")],
      },
    }),
    { mode: 0o600 },
  );
  return file;
}

// The connector gets its configuration path and nothing of the server's environment.
const connectorEnv = (config: string): NodeJS.ProcessEnv => ({
  PATH: env("PATH"),
  ACTIVEDIQ_CONNECTOR_CONFIG: config,
});

/** `connector enrol`, token on standard input. */
function enrol(config: string, token: string): Promise<{ code: number | null; output: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(connectorBin, ["enrol", env("ADIQ_PROD_FLEET"), env("ADIQ_PROD_PIN")], {
      env: connectorEnv(config),
      stdio: ["pipe", "pipe", "pipe"],
    });
    let output = "";
    child.stdout.on("data", (d: Buffer) => (output += d.toString()));
    child.stderr.on("data", (d: Buffer) => (output += d.toString()));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, output }));
    child.stdin.end(`${token}\n`);
  });
}

function startConnector(config: string): ChildProcess {
  const log = openSync(`${connectorDir}/connector.log`, "a", 0o600);
  const child = spawn(connectorBin, [], {
    env: connectorEnv(config),
    stdio: ["ignore", log, log],
  });
  closeSync(log);
  return child;
}

interface Verified {
  verification: {
    verdict: string;
    checks: { check: string; outcome: string; reason: string | null }[];
  };
}

/** Whether a search answer lists the user. */
const lists = (answer: Answer): boolean => answer.body.includes(`"samAccountName":"${sam}"`);

test("a production install adds a directory and reads it", async ({ page, browser }) => {
  test.setTimeout(20 * 60_000);
  const transcript: string[] = [];
  page.on("response", async (r) => {
    const url = new URL(r.url());
    if (!url.pathname.startsWith("/api/v1/connections")) return;
    let body = await r.text().catch(() => "");
    body = body.replace(/("token"\s*:\s*")[^"]*"/g, '$1[redacted]"');
    transcript.push(`${r.request().method()} ${url.pathname} -> ${r.status()} ${body}`);
  });
  let connector: ChildProcess | undefined;
  try {
    // Both accounts exist before any directory does, so neither gets a grant from account creation.
    const admin = await createLocalAccount(`prod-${randomBytes(4).toString("hex")}`);
    const second = await createLocalAccount(`other-${randomBytes(4).toString("hex")}`);
    usedSteps.set(admin.id, nowStep());
    usedSteps.set(second.id, nowStep());

    // 1. Create a draft from the empty state.
    await signIn(page, admin, "/settings/directories");
    await expect(page.getByText("No directory is connected yet")).toBeVisible();
    await page.screenshot({ path: `${evidence}/1-empty.png` });
    await page.getByRole("button", { name: "Add a directory" }).click();
    await page.getByLabel("Name").fill("lab.activediq.test");
    const activate = page.getByRole("button", { name: "Activate directory" });
    await press(page, admin, page.getByRole("button", { name: "Create draft" }), activate);
    const id = new URL(page.url()).pathname.split("/").pop() ?? "";
    expect(id).toMatch(/^[0-9a-f-]{36}$/);

    // 2. Unverified: the screen does not offer activation and the API refuses it.
    await expect(activate).toBeDisabled();
    let refused = await call(page, "POST", `/connections/${id}/activate`);
    if (refused.body.includes("step-up-required")) {
      const stepped = await call(page, "POST", "/auth/step-up", {
        code: await freshCode(page, admin),
      });
      expect(stepped.status).toBeLessThan(300);
      refused = await call(page, "POST", `/connections/${id}/activate`);
    }
    expect([409, 503], refused.body).toContain(refused.status);
    expect((await call(page, "GET", `/connections/${id}`)).body).toContain('"state":"draft"');
    await page.reload();

    // 3. Issue the token; it is shown once.
    await page.getByRole("button", { name: "Issue connector token" }).click();
    const shown = page.locator("code.cn-token");
    await press(page, admin, page.getByRole("button", { name: "Issue token" }), shown);
    const token = (await shown.innerText()).trim();
    await page.getByRole("button", { name: "I have stored it" }).click();
    await expect(shown).toHaveCount(0);
    expect((await call(page, "GET", `/connections/${id}`)).body.includes(token)).toBe(false);

    // 4. A wrong token is refused, the real one enrols, and it does not work twice.
    const wrong = token.slice(0, -1) + (token.endsWith("A") ? "B" : "A");
    const bad = await enrol(connectorConfig("wrong", id), wrong);
    expect(bad.code, "a wrong token must be refused").not.toBe(0);
    expect(bad.output.includes(wrong)).toBe(false);
    const config = connectorConfig("real", id);
    const good = await enrol(config, token);
    expect(good.output.includes(token)).toBe(false);
    expect(good.code, good.output).toBe(0);
    const reused = await enrol(connectorConfig("reused", id), token);
    expect(reused.code, "a used token must be refused").not.toBe(0);
    expect(reused.output.includes(token)).toBe(false);

    // 5. Start the connector and verify until its tunnel is attached.
    connector = startConnector(config);
    let last = "";
    await expect(async () => {
      expect(connector?.exitCode, "the connector stopped: see connector.log").toBeNull();
      const answered = page.waitForResponse((r) => r.url().endsWith(`/${id}/verify`), {
        timeout: 90_000,
      });
      await page.getByRole("button", { name: "Verify connection" }).click();
      const res = await answered;
      last = await res.text();
      expect(res.status(), last).toBe(200);
      const run = (JSON.parse(last) as Verified).verification;
      const open = run.checks.filter((c) => c.outcome !== "pass");
      expect(run.verdict, JSON.stringify(open)).toBe("pass");
    }).toPass({ timeout: 4 * 60_000, intervals: [5_000] });
    await page.screenshot({ path: `${evidence}/2-verified.png`, fullPage: true });

    // 6. Activate.
    await press(page, admin, activate, page.getByText("Active", { exact: true }).first());
    await page.screenshot({ path: `${evidence}/3-active.png`, fullPage: true });

    // 7. The first sync runs through the connector; the seeded user is found.
    await waitForFirstSync(page, sam, { timeoutMs: 10 * 60_000 });
    await page.getByRole("searchbox", { name: "Search users" }).fill(sam);
    await expect(page.getByRole("row", { name: new RegExp(sam) })).toBeVisible();
    await page.screenshot({ path: `${evidence}/4-found.png` });
    expect(lists(await call(page, "POST", "/directory/search", { q: sam }))).toBe(true);

    // 8. The All Users report lists that user.
    const started = page.waitForResponse(
      (r) => r.request().method() === "POST" && r.url().endsWith("/api/v1/reports/runs"),
    );
    await page.goto("/reports/usr-01");
    const runId = ((await (await started).json()) as { id: string }).id;
    await expect(page.locator("tbody tr[data-row]").first()).toBeVisible({ timeout: 120_000 });
    let cursor: string | null = null;
    let found = false;
    do {
      const query: string = cursor === null ? "" : `&cursor=${encodeURIComponent(cursor)}`;
      const answer = await call(page, "GET", `/reports/runs/${runId}/rows?limit=200${query}`);
      expect(answer.status, answer.body).toBe(200);
      const rows = JSON.parse(answer.body) as {
        rows: unknown[];
        page: { nextCursor: string | null };
      };
      found = JSON.stringify(rows.rows).includes(sam);
      cursor = rows.page.nextCursor;
    } while (!found && cursor !== null);
    expect(found, `the report did not list ${sam}`).toBe(true);
    await page.screenshot({ path: `${evidence}/5-report.png` });

    // 9. The second administrator, never granted, reads nothing of it.
    const context = await browser.newContext({
      baseURL: env("ADIQ_BASE_URL"),
    });
    const other = await context.newPage();
    await signIn(other, second, "/directory/users");
    const search = await call(other, "POST", "/directory/search", { q: sam });
    expect([200, 403], search.body).toContain(search.status);
    expect(lists(search)).toBe(false);
    expect([403, 404]).toContain((await call(other, "GET", `/connections/${id}`)).status);
    await other.screenshot({ path: `${evidence}/6-second-admin.png` });
    await context.close();

    expect(readFileSync(env("ADIQ_PROD_SERVER_LOG"), "utf8").includes(token)).toBe(false);
    expect(readFileSync(`${connectorDir}/connector.log`, "utf8").includes(token)).toBe(false);
  } finally {
    connector?.kill();
    writeFileSync(`${evidence}/api-transcript.txt`, `${transcript.join("\n")}\n`);
  }
});
