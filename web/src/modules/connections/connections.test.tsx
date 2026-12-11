// @vitest-environment jsdom
import { act, type ReactElement } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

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

type Answer = { status?: number; body: unknown };
let answers: Record<string, Answer | (() => Answer)>;
let calls: { key: string; headers: Headers; body: string; cache: RequestCache }[];

const client = createApiClient({
  baseUrl: `http://console.test${API_BASE_URL}`,
  fetch: async (request) => {
    const key = `${request.method} ${new URL(request.url).pathname.slice(API_BASE_URL.length)}`;
    calls.push({ key, headers: request.headers, body: await request.text(), cache: request.cache });
    const found = answers[key];
    const a = typeof found === "function" ? found() : found;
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
    answers["GET /connections/summary"] = { body: { connectionCount: 0 } };
    await show(<ConnectionsPage client={client} />);
    expect(text()).toContain("No directory is connected yet");
  });

  it("does not claim there is none when drafts exist", async () => {
    answers["GET /connections/health"] = { body: { items: [] } };
    answers["GET /connections/summary"] = { body: { connectionCount: 1 } };
    await show(<ConnectionsPage client={client} />);
    expect(text()).not.toContain("No directory is connected yet");
    expect(text()).toContain("Drafts are not listed");
  });

  it("renders health rows from the API and says how many are not listed", async () => {
    answers["GET /connections/health"] = { body: { items: [healthRow] } };
    answers["GET /connections/summary"] = { body: { connectionCount: 3 } };
    await show(<ConnectionsPage client={client} />);
    expect(host.querySelector("tbody a")?.getAttribute("href")).toBe(`/settings/directories/${ID}`);
    expect(text()).toContain("Lagging");
    expect(text()).toContain("Not synced yet");
    expect(text()).toContain("1 of 2");
    expect(text()).toContain("2 connections are not listed");
  });

  it("names the problem title on 403, with no retry", async () => {
    answers["GET /connections/health"] = problem(403, "You may not read connections");
    answers["GET /connections/summary"] = { body: { connectionCount: 0 } };
    await show(<ConnectionsPage client={client} />);
    expect(host.querySelector('[role="alert"]')?.textContent).toContain(
      "You may not read connections",
    );
    expect(host.querySelector("button")).toBeNull();
  });
});

describe("detail", () => {
  it("shows what the API says about a draft", async () => {
    answers["GET /auth/session"] = { body: { permissions: [] } };
    answers[`GET /connections/${ID}`] = { body: connection() };
    await show(<ConnectionDetail id={ID} client={client} />);
    expect(text()).toContain("corp.lab.test");
    expect(text()).toContain("Draft");
    expect(text()).toContain("Not read yet");
    expect(calls.map((c) => c.key)).not.toContain("GET /connections/health");
  });
});
