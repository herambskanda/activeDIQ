// @vitest-environment jsdom
import { act, type ReactElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { API_BASE_URL, createApiClient } from "../../api/client";
import { collectContributions } from "../../app/modules";
import { connectionsModule } from ".";
import { ConnectionDetail } from "./connection-detail";
import { ConnectionsPage } from "./connections-page";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

// Fixtures live in tests only (CLAUDE.md rule 6).
const ID = "11111111-1111-4111-8111-111111111111";
const connection = (over: Record<string, unknown> = {}) => ({
  id: ID,
  kind: "ad_forest",
  displayName: "corp.lab.test",
  state: "draft",
  transport: "ldaps",
  directoryIdentity: null,
  credentialId: "22222222-2222-4222-8222-222222222222",
  lastVerificationId: null,
  verifiedAt: null,
  createdAt: "2026-11-15T13:40:00Z",
  updatedAt: "2026-11-15T13:40:00Z",
  ...over,
});
const healthRow = {
  id: ID,
  displayName: "corp.lab.test",
  state: "lagging",
  lastSyncAt: null,
  lagSeconds: null,
  dcReachable: 1,
  dcTotal: 2,
};

const listed = (items: unknown[] = []) => ({ body: { items, page: { nextCursor: null } } });
const listRow = (state: string, over: Record<string, unknown> = {}) => ({
  id: ID,
  kind: "ad_forest",
  displayName: "corp.lab.test",
  state,
  createdAt: "2026-11-15T13:40:00Z",
  ...over,
});

type Answer = { status?: number; body: unknown };
let answers: Record<string, Answer | (() => Answer | Promise<Answer>)>;
let calls: { key: string; headers: Headers; body: string; cache: RequestCache }[];

const client = createApiClient({
  baseUrl: `http://console.test${API_BASE_URL}`,
  fetch: async (request) => {
    const key = `${request.method} ${new URL(request.url).pathname.slice(API_BASE_URL.length)}`;
    calls.push({ key, headers: request.headers, body: await request.text(), cache: request.cache });
    const found = answers[key];
    const a = typeof found === "function" ? await found() : found;
    if (!a) throw new Error(`unexpected call ${key}`);
    const status = a.status ?? 200;
    return new Response(JSON.stringify(a.body), {
      status,
      headers: {
        "Content-Type": status < 400 ? "application/json" : "application/problem+json",
      },
    });
  },
});

let host: HTMLDivElement;
let root: Root;
beforeEach(() => {
  answers = {};
  calls = [];
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});
afterEach(() => {
  act(() => root.unmount());
  document.body.replaceChildren();
});

const settle = () => act(() => new Promise<void>((r) => setTimeout(r, 0)));
async function show(el: ReactElement) {
  act(() => root.render(el));
  await settle();
  await settle();
}
const text = () => document.body.textContent ?? "";
const problem = (status: number, title: string, type = "about:blank") => ({
  status,
  body: { type, title, status },
});

describe("connections module", () => {
  it("registers the list and detail routes with a gated nav entry", () => {
    const got = collectContributions([connectionsModule]);
    expect(got.routes.map((r) => r.path)).toEqual([
      "/settings/directories",
      "/settings/directories/*",
    ]);
    expect(got.nav[0]?.requires).toBe("connections.read");
  });
});

describe("list", () => {
  it("shows the empty state only when the tenant has no connection", async () => {
    answers["GET /connections/health"] = { body: { items: [] } };
    answers["GET /connections"] = listed();
    await show(<ConnectionsPage client={client} />);
    expect(text()).toContain("No directory is connected yet");
  });

  it("lists draft and verifying connections with their state, across pages", async () => {
    const draft = "33333333-3333-4333-8333-333333333333";
    const pages = [
      {
        items: [listRow("draft", { id: draft, displayName: "a.lab.test" })],
        page: { nextCursor: "c2" },
      },
      {
        items: [listRow("verifying", { displayName: "b.lab.test" })],
        page: { nextCursor: null },
      },
    ];
    answers["GET /connections/health"] = { body: { items: [] } };
    answers["GET /connections"] = () => ({ body: pages.shift() });
    await show(<ConnectionsPage client={client} />);
    const rows = [...host.querySelectorAll("tbody tr")].map((r) => r.textContent);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toContain("Draft - not verified");
    expect(rows[1]).toContain("Verifying");
    expect(host.querySelector("tbody a")?.getAttribute("href")).toBe(
      `/settings/directories/${draft}`,
    );
    expect(text()).not.toContain("not listed");
  });

  it("renders health rows from the API and says how many are not listed", async () => {
    answers["GET /connections/health"] = { body: { items: [healthRow] } };
    answers["GET /connections"] = listed([
      listRow("active"),
      listRow("decommissioning", { id: "33333333-3333-4333-8333-333333333333" }),
    ]);
    await show(<ConnectionsPage client={client} />);
    expect(host.querySelector("tbody a")?.getAttribute("href")).toBe(`/settings/directories/${ID}`);
    expect(host.querySelectorAll("tbody tr")).toHaveLength(1);
    expect(text()).toContain("Lagging");
    expect(text()).toContain("Not synced yet");
    expect(text()).toContain("1 of 2");
    expect(text()).toContain("1 connection is being removed and not listed");
  });

  it("says the domain controllers are not reported instead of 0 of 0", async () => {
    answers["GET /connections/health"] = {
      body: { items: [{ ...healthRow, state: "synced", dcReachable: 0, dcTotal: 0 }] },
    };
    answers["GET /connections"] = listed([listRow("active")]);
    await show(<ConnectionsPage client={client} />);
    expect(text()).toContain("Not reported");
    expect(text()).not.toContain("0 of 0");
  });

  it("heads the status column Health, the word the detail uses", async () => {
    answers["GET /connections/health"] = { body: { items: [healthRow] } };
    answers["GET /connections"] = listed([listRow("active")]);
    await show(<ConnectionsPage client={client} />);
    const headers = [...host.querySelectorAll("thead th")].map((h) => h.textContent);
    expect(headers).toContain("Health");
    expect(headers).not.toContain("State");
  });

  it("names the problem title on 403, with no retry", async () => {
    answers["GET /connections/health"] = problem(403, "You may not read connections");
    answers["GET /connections"] = listed();
    await show(<ConnectionsPage client={client} />);
    expect(host.querySelector('[role="alert"]')?.textContent).toContain(
      "You may not read connections",
    );
    expect(host.querySelector("button")).toBeNull();
  });
});

const press = async (label: string) => {
  const button = [...document.querySelectorAll("button")].find((b) => b.textContent === label);
  if (!button) throw new Error(`no button ${label}`);
  await act(async () => button.click());
  await settle();
  await settle();
};
function type(selector: string, value: string) {
  const input = document.querySelector<HTMLInputElement>(selector);
  if (!input) throw new Error(`no input ${selector}`);
  const set = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;
  act(() => {
    set?.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}
const session = (...permissions: string[]) => ({ body: { permissions } });

const skeleton = () => host.querySelector('[role="status"][aria-label]');
/** An answer the test releases when it has looked at the screen. */
function held() {
  let release: (a: Answer) => void = () => {};
  const answer = new Promise<Answer>((r) => (release = r));
  return { answer: () => answer, release: (a: Answer) => release(a) };
}

describe("loading and server errors (M2a-F3 A10)", () => {
  it("shows the list skeleton until the list answers", async () => {
    const list = held();
    answers["GET /auth/session"] = session("connections.manage");
    answers["GET /connections/health"] = { body: { items: [] } };
    answers["GET /connections"] = list.answer;
    await show(<ConnectionsPage client={client} />);
    expect(skeleton()?.getAttribute("aria-label")).toBe("Loading directories");
    expect(text()).not.toContain("No directory is connected yet");
    expect(document.querySelector("button")).toBeNull();
    await act(async () => list.release(listed()));
    await settle();
    expect(skeleton()).toBeNull();
    expect(text()).toContain("No directory is connected yet");
  });

  it("shows the detail skeleton until the connection answers", async () => {
    const one = held();
    answers["GET /auth/session"] = session();
    answers[`GET /connections/${ID}`] = one.answer;
    await show(<ConnectionDetail id={ID} client={client} />);
    expect(skeleton()?.getAttribute("aria-label")).toBe("Loading the directory");
    await act(async () => one.release({ body: connection() }));
    await settle();
    expect(skeleton()).toBeNull();
    expect(text()).toContain("corp.lab.test");
  });

  it.each([500, 503])(
    "names the problem title on a %i from the list, and Retry reads again",
    async (status) => {
      answers["GET /auth/session"] = session();
      answers["GET /connections/health"] = { body: { items: [] } };
      answers["GET /connections"] = problem(status, "The list could not be read");
      await show(<ConnectionsPage client={client} />);
      expect(host.querySelector('[role="alert"]')?.textContent).toContain(
        "The list could not be read",
      );
      expect(skeleton()).toBeNull();
      expect(text()).not.toContain("No directory is connected yet");
      answers["GET /connections"] = listed([listRow("draft")]);
      await press("Retry");
      expect(host.querySelector('[role="alert"]')).toBeNull();
      expect(host.querySelector("tbody")?.textContent).toContain("corp.lab.test");
    },
  );

  it("names the problem title on a 500 from the detail, and Retry reads again", async () => {
    answers["GET /auth/session"] = session();
    answers[`GET /connections/${ID}`] = problem(500, "The directory could not be read");
    await show(<ConnectionDetail id={ID} client={client} />);
    expect(host.querySelector('[role="alert"]')?.textContent).toContain(
      "The directory could not be read",
    );
    expect(skeleton()).toBeNull();
    answers[`GET /connections/${ID}`] = { body: connection() };
    await press("Retry");
    expect(host.querySelector('[role="alert"]')).toBeNull();
    expect(text()).toContain("corp.lab.test");
  });
});

describe("add sheet", () => {
  it("is offered only to a session that may manage connections", async () => {
    answers["GET /auth/session"] = session();
    answers["GET /connections/health"] = { body: { items: [] } };
    answers["GET /connections"] = listed();
    await show(<ConnectionsPage client={client} />);
    expect(document.querySelector("button")).toBeNull();
  });

  it("asks for the code on step-up, then creates with the same request ID and opens the draft", async () => {
    answers["GET /auth/session"] = session("connections.manage");
    answers["GET /connections/health"] = { body: { items: [] } };
    answers["GET /connections"] = listed();
    let fresh = false;
    answers["POST /connections"] = () =>
      fresh
        ? { status: 201, body: connection() }
        : problem(401, "Step-up required", "/problems/step-up-required");
    answers["POST /auth/step-up"] = () => {
      fresh = true;
      return { body: {} };
    };
    await show(<ConnectionsPage client={client} />);
    await press("Add a directory");
    type('[role="dialog"] input[maxlength="200"]', " corp.lab.test ");
    await press("Create draft");
    type('input[autocomplete="one-time-code"]', "123456");
    await press("Create draft");
    const posts = calls.filter((c) => c.key === "POST /connections");
    expect(posts).toHaveLength(2);
    expect(posts[0]?.headers.get("Idempotency-Key")).toBe(posts[1]?.headers.get("Idempotency-Key"));
    expect(JSON.parse(posts[1]?.body ?? "")).toEqual({
      kind: "ad_forest",
      displayName: "corp.lab.test",
      transport: "ldaps",
    });
    expect(window.location.pathname).toBe(`/settings/directories/${ID}`);
  });
});

describe("draft setup", () => {
  it("keeps Activate off until a run passes and shows each check", async () => {
    answers["GET /auth/session"] = session("connections.verify", "connections.manage");
    answers[`GET /connections/${ID}`] = { body: connection() };
    answers[`POST /connections/${ID}/verify`] = {
      body: {
        connection: connection({ verifiedAt: "2026-11-15T13:41:00Z" }),
        verification: {
          id: ID,
          kind: "onboarding",
          verdict: "refused",
          startedAt: "2026-11-15T13:40:00Z",
          completedAt: "2026-11-15T13:41:00Z",
          checkListVersion: 1,
          checks: [
            {
              check: "V7",
              title: "Over-privilege",
              outcome: "fail",
              reason: "tier0_group_member",
              message: "The identity is a member of a Tier-0 group.",
              findingCount: 1,
            },
          ],
        },
      },
    };
    await show(<ConnectionDetail id={ID} client={client} />);
    const activate = () =>
      [...document.querySelectorAll("button")].find((b) => b.textContent === "Activate directory");
    expect(activate()?.disabled).toBe(true);
    await press("Verify connection");
    expect(text()).toContain("Verification refused");
    expect(text()).toContain("tier0_group_member");
    expect(activate()?.disabled).toBe(true);
  });
});

describe("connector token", () => {
  const TOKEN = "fixture-enrolment-token";
  const issue = `POST /connections/${ID}/connector-token`;
  beforeEach(() => {
    answers["GET /auth/session"] = session("fleet.enrollment.issue");
    answers[`GET /connections/${ID}`] = { body: connection() };
    answers[issue] = {
      status: 201,
      body: { token: TOKEN, componentId: ID, tokenId: ID, expiresAt: "2026-11-15T14:40:00Z" },
    };
  });

  const holdsToken = () =>
    document.documentElement.outerHTML.includes(TOKEN) ||
    window.location.href.includes(TOKEN) ||
    JSON.stringify([{ ...localStorage }, { ...sessionStorage }]).includes(TOKEN) ||
    document.cookie.includes(TOKEN);

  it.each(["I have stored it", "Close"])(
    "shows the token once and keeps nothing after %s",
    async (way) => {
      const logged = ["log", "info", "warn", "error", "debug"].map((m) =>
        vi.spyOn(console, m as "log"),
      );
      await show(<ConnectionDetail id={ID} client={client} />);
      await press("Issue connector token");
      await press("Issue token");
      expect(text()).toContain(TOKEN);
      expect(calls.find((c) => c.key === issue)?.cache).toBe("no-store");
      expect(window.location.href).not.toContain(TOKEN);
      await press(way);
      expect(holdsToken()).toBe(false);
      await press("Issue connector token");
      expect(holdsToken()).toBe(false);
      expect(calls.filter((c) => c.key === issue)).toHaveLength(1);
      expect(JSON.stringify(logged.map((s) => s.mock.calls))).not.toContain(TOKEN);
      logged.forEach((s) => s.mockRestore());
    },
  );

  it("drops the token when the page is hidden", async () => {
    await show(<ConnectionDetail id={ID} client={client} />);
    await press("Issue connector token");
    await press("Issue token");
    act(() => void window.dispatchEvent(new Event("pagehide")));
    expect(holdsToken()).toBe(false);
  });

  it("is not offered without fleet.enrollment.issue", async () => {
    answers["GET /auth/session"] = session("connections.manage");
    await show(<ConnectionDetail id={ID} client={client} />);
    expect(text()).not.toContain("Issue connector token");
  });
});

describe("detail", () => {
  it("says suspended once, and does not claim 0 of 0 domain controllers", async () => {
    answers["GET /auth/session"] = { body: { permissions: [] } };
    answers[`GET /connections/${ID}`] = { body: connection({ state: "suspended" }) };
    answers["GET /connections/health"] = {
      body: { items: [{ ...healthRow, state: "suspended", dcReachable: 0, dcTotal: 0 }] },
    };
    await show(<ConnectionDetail id={ID} client={client} />);
    expect(text().match(/Suspended/g)).toHaveLength(1);
    expect(text()).toContain("Not reported");
    expect(text()).not.toContain("0 of 0");
  });

  it("shows what the API says about a draft", async () => {
    answers["GET /auth/session"] = { body: { permissions: [] } };
    answers[`GET /connections/${ID}`] = { body: connection() };
    await show(<ConnectionDetail id={ID} client={client} />);
    expect(text()).toContain("corp.lab.test");
    expect(text()).toContain("Draft");
    expect(text()).toContain("Not read yet");
    expect(calls.map((c) => c.key)).not.toContain("GET /connections/health");
  });

  it("shows the credential reference short and muted, with the whole value kept", async () => {
    answers["GET /auth/session"] = { body: { permissions: [] } };
    answers[`GET /connections/${ID}`] = { body: connection() };
    await show(<ConnectionDetail id={ID} client={client} />);
    const short = document.querySelector<HTMLElement>(".cn-shortid");
    expect(short?.getAttribute("title")).toBe("22222222-2222-4222-8222-222222222222");
    expect(short?.querySelector("[aria-hidden]")?.textContent).toBe("22222222…");
    expect(short?.querySelector(".diq-sr-only")?.textContent).toBe(
      "22222222-2222-4222-8222-222222222222",
    );
  });
});
