// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { createApiClient } from "../../api/client";
import { collectContributions } from "../../app/modules";
import { accountModule } from ".";
import { ProfilePage } from "./profile-page";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

let calls: string[];
let answer: () => Response;
let container: HTMLElement;
let root: Root;
const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": status >= 400 ? "application/problem+json" : "application/json" },
  });
const client = createApiClient({
  baseUrl: "http://localhost/api/v1",
  fetch: async (r) => {
    calls.push(`${r.method} ${new URL(r.url).pathname}`);
    return answer();
  },
});
beforeEach(() => {
  calls = [];
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});
afterEach(() => {
  act(() => root.unmount());
  container.remove();
});
const flush = async () => {
  for (let i = 0; i < 6; i++) await act(async () => new Promise((r) => setTimeout(r, 0)));
};
const mount = async () => {
  act(() => root.render(<ProfilePage client={client} />));
  await flush();
};
const text = () => document.body.textContent ?? "";

describe("my profile", () => {
  it("registers /me with a palette entry", () => {
    const got = collectContributions([accountModule]);
    expect(got.routes.map((r) => r.path)).toEqual(["/me"]);
    expect(got.palette[0]?.route).toBe("/me");
  });

  it("shows loading, then the account as served, read-only", async () => {
    answer = () =>
      json(200, {
        id: "7c0e3b3e-0000-4000-8000-000000000001",
        displayName: "Ada Byron",
        language: "de",
      });
    act(() => root.render(<ProfilePage client={client} />));
    expect(document.querySelector('[aria-label="Loading your profile"]')).not.toBeNull();
    await flush();
    expect(text()).toContain("Ada Byron");
    expect(text()).toContain("7c0e3b3e-0000-4000-8000-000000000001");
    expect(text()).toContain("(de)");
    expect(calls).toEqual(["GET /api/v1/account/profile"]);
    expect(document.querySelector("select, input, [role=combobox]")).toBeNull();
  });

  it("says when no language was chosen", async () => {
    answer = () => json(200, { id: "a", displayName: "Ada" });
    await mount();
    expect(text()).toContain("Not chosen");
  });

  it("explains a 401 without a retry, and retries a server error", async () => {
    answer = () => json(401, { type: "about:blank", title: "No", status: 401 });
    await mount();
    expect(text()).toContain("You are not signed in");
    expect([...document.querySelectorAll("button")]).toHaveLength(0);
    act(() => root.unmount());
    root = createRoot(container);
    answer = () => json(500, { type: "about:blank", title: "Down", status: 500, traceId: "t-1" });
    await mount();
    expect(text()).toContain("t-1");
    answer = () => json(200, { id: "a", displayName: "Ada" });
    await act(async () => document.querySelector("button")?.click());
    await flush();
    expect(text()).toContain("Ada");
  });
});
