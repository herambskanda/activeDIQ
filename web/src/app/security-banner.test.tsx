// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { API_BASE_URL, createApiClient } from "../api/client";
import { SecurityBanner } from "./security-banner";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const json = (status: number, body?: unknown) =>
  new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
const problem = (status: number, type: string, detail?: string) =>
  json(status, { type, title: "No", status, ...(detail ? { detail } : {}) });

const alert = (id: string, acknowledge: string, severity = "critical") => ({
  id: `00000000-0000-4000-8000-00000000000${id}`,
  kind: "operation",
  severity,
  reason: "tier0_after_write",
  createdAt: "2026-12-13T10:00:00Z",
  operation: `op-${id}`,
  initiatorIds: ["p1"],
  findings: [{ object: "g1", bases: ["admin_count"] }],
  acknowledge,
});

let container: HTMLElement;
let root: Root;
let calls: string[];
let items: unknown[];
let listStatus: number;
let ack: () => Response;

const client = createApiClient({
  baseUrl: "http://localhost/api/v1",
  fetch: async (req) => {
    const path = new URL(req.url).pathname.replace(API_BASE_URL, "");
    calls.push(`${req.method} ${path}`);
    if (path === "/security/alerts") {
      return listStatus === 200
        ? json(200, { items, hasMore: false })
        : problem(listStatus, "/problems/x");
    }
    if (path === "/auth/step-up") return json(204);
    return ack();
  },
});

const settle = () => act(() => new Promise((r) => setTimeout(r, 20)));
const render = async () => {
  await act(async () => root.render(<SecurityBanner client={client} />));
  await settle();
};
const button = (name: string) =>
  [...container.querySelectorAll("button")].find((b) => b.textContent === name);
const click = async (name: string) => {
  await act(async () => button(name)?.click());
  await settle();
};

beforeEach(() => {
  container = document.body.appendChild(document.createElement("div"));
  root = createRoot(container);
  calls = [];
  items = [alert("1", "allowed")];
  listStatus = 200;
  ack = () => {
    items = [];
    return json(204);
  };
});
afterEach(async () => {
  await act(async () => root.unmount());
  container.remove();
});

describe("SecurityBanner", () => {
  it("shows the server's alerts with no dismiss, and drops one only after the server records it", async () => {
    await render();
    expect(container.textContent).toContain("1 security alert needs your attention");
    expect(container.textContent).toContain("A change reached a Tier 0 object");
    expect(container.textContent).toContain("g1 (admin_count)");
    expect([...container.querySelectorAll("button")].map((b) => b.textContent)).toEqual([
      "Acknowledge",
    ]);
    await click("Acknowledge");
    expect(calls).toContain(
      "PUT /security/alerts/00000000-0000-4000-8000-000000000001/acknowledgement",
    );
    expect(container.textContent).toBe("");
  });

  it("offers no control for an alert about the reader", async () => {
    items = [alert("1", "refused")];
    await render();
    expect(container.textContent).toContain("Another tenant owner has to acknowledge it.");
    expect(container.querySelector("button")).toBeNull();
  });

  it("asks for the second factor before the sole owner acknowledges their own alert", async () => {
    items = [alert("1", "step_up")];
    await render();
    await click("Acknowledge");
    expect(calls.filter((c) => !c.startsWith("GET"))).toEqual([]);
    const input = container.querySelector("input") as HTMLInputElement;
    await act(async () => {
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set?.call(
        input,
        "123456",
      );
      input.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await click("Confirm and acknowledge");
    expect(calls.filter((c) => !c.startsWith("GET"))[0]).toBe("POST /auth/step-up");
    expect(container.textContent).toBe("");
  });

  it("keeps the alert and says why when the server refuses", async () => {
    ack = () => problem(403, "/problems/forbidden", "This alert is about you.");
    await render();
    await click("Acknowledge");
    expect(container.textContent).toContain("was not acknowledged. This alert is about you.");
    expect(button("Acknowledge")).toBeDefined();
  });

  it("says a failed load is a failure, not an empty list, and retries", async () => {
    listStatus = 500;
    await render();
    expect(container.textContent).toContain("could not be loaded");
    listStatus = 200;
    await click("Try again");
    expect(container.textContent).toContain("needs your attention");
  });

  it("renders nothing when there are none or the session may not read them", async () => {
    items = [];
    await render();
    expect(container.textContent).toBe("");
    listStatus = 403;
    await act(async () => window.dispatchEvent(new Event("focus")));
    await settle();
    expect(container.textContent).toBe("");
  });

  it("collapses a long list behind a real disclosure", async () => {
    items = ["1", "2", "3", "4", "5"].map((i) => alert(i, "allowed", "high"));
    await render();
    expect(container.querySelectorAll("li")).toHaveLength(3);
    await click("Show all 5 alerts");
    expect(container.querySelectorAll("li")).toHaveLength(5);
  });

  it("announces the title only, never the list and its forms", async () => {
    await render();
    const live = [...container.querySelectorAll('[role="alert"]')];
    expect(live.map((e) => e.textContent)).toEqual(["1 security alert needs your attention"]);
  });

  it("moves focus to the main region when the last alert goes", async () => {
    const main = document.body.appendChild(document.createElement("main"));
    main.tabIndex = -1;
    await render();
    await click("Acknowledge");
    expect(document.activeElement).toBe(main);
    main.remove();
  });
});
