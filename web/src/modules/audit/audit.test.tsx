// @vitest-environment jsdom
/* eslint-disable @typescript-eslint/no-non-null-assertion -- tests assert on fixtures they just built */
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { API_BASE_URL, createApiClient } from "../../api/client";
import { collectContributions } from "../../app/modules";
import { auditModule } from ".";
import { ActivityPage } from "./activity-page";
import { queryOf } from "./api";
import { draftErrors, filtersOf } from "./model";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const GUID = "3f2504e0-4f89-11d3-9a0c-0305e82c3301";
const event = (seq: number, extra: Record<string, unknown> = {}) => ({
  seq: String(seq),
  eventId: `e-${seq}`,
  kind: "step.applied",
  at: "2026-12-01T10:00:00Z",
  requester: { id: "tech-1", kind: "technician" },
  via: [{ id: "console", kind: "client" }],
  component: "runner",
  outcome: "success",
  ...extra,
});

let urls: URL[];
let answer: (u: URL) => Response;
let container: HTMLElement;
let root: Root;

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": status >= 400 ? "application/problem+json" : "application/json" },
  });
const client = createApiClient({
  baseUrl: "http://localhost/api/v1",
  fetch: async (request) => {
    const u = new URL(request.url);
    u.pathname = u.pathname.replace(API_BASE_URL, "");
    urls.push(u);
    return answer(u);
  },
});

beforeEach(() => {
  urls = [];
  answer = () => json(200, { items: [], nextCursor: null });
  window.history.replaceState(null, "", "/audit/activity");
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});
afterEach(() => {
  act(() => root.unmount());
  container.remove();
});

const flush = async () => {
  for (let i = 0; i < 8; i++) await act(async () => new Promise((r) => setTimeout(r, 0)));
};
const mount = async () => {
  act(() => root.render(<ActivityPage client={client} />));
  await flush();
};
const text = () => document.body.textContent ?? "";
const button = (name: string) =>
  [...document.querySelectorAll("button")].find((b) => b.textContent === name);
const fill = (label: string, value: string) =>
  act(() => {
    const l = [...document.querySelectorAll("label")].find((e) => e.textContent === label)!;
    const el = document.getElementById(l.htmlFor) as HTMLInputElement;
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
  });

describe("audit activity", () => {
  it("registers a gated menu entry and a palette entry", () => {
    const got = collectContributions([auditModule]);
    expect(got.nav[0]).toMatchObject({ route: "/audit/activity", requires: "audit.read" });
    expect(got.palette[0]?.route).toBe("/audit/activity");
  });

  it("shows loading, then events in the order the API returned", async () => {
    answer = () => json(200, { items: [event(1), event(2)], nextCursor: null });
    act(() => root.render(<ActivityPage client={client} />));
    expect(document.querySelector('[aria-label="Loading audit events"]')).not.toBeNull();
    await flush();
    const rows = [...document.querySelectorAll("tbody tr")].map((r) => r.textContent);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toContain("1");
    expect(text()).toContain("via console");
    expect(text()).toContain("2 events shown. That is the end of the audit trail.");
    expect(button("Load more")).toBeUndefined();
  });

  it("links a target whose class has an object page, and shows no link otherwise", async () => {
    answer = () =>
      json(200, {
        items: [
          event(1, { target: GUID, targetClass: "user", connection: "c1" }),
          event(2, { target: GUID, targetClass: "organizationalUnit" }),
        ],
        nextCursor: null,
      });
    await mount();
    const links = [...document.querySelectorAll("tbody a")];
    expect(links).toHaveLength(1);
    expect(links[0]!.getAttribute("href")).toBe(`/directory/users/${GUID}?connection=c1`);
  });

  it("follows nextCursor with Load more, and says when a page is empty but more remains", async () => {
    answer = (u) =>
      u.searchParams.get("cursor") === null
        ? json(200, { items: [], nextCursor: "c2" })
        : json(200, { items: [event(5)], nextCursor: null });
    await mount();
    expect(text()).toContain("More of the audit trail remains to be searched.");
    await act(async () => button("Load more")!.click());
    await flush();
    expect(urls[1]!.searchParams.get("cursor")).toBe("c2");
    expect(document.querySelectorAll("tbody tr")).toHaveLength(1);
    expect(button("Load more")).toBeUndefined();
  });

  it("keeps the events when a further page fails", async () => {
    answer = (u) =>
      u.searchParams.get("cursor") === null
        ? json(200, { items: [event(1)], nextCursor: "c2" })
        : json(500, { type: "about:blank", title: "Boom", status: 500 });
    await mount();
    await act(async () => button("Load more")!.click());
    await flush();
    expect(document.querySelectorAll("tbody tr")).toHaveLength(1);
    expect(document.querySelector('[role="alert"]')?.textContent).toContain("Boom");
    expect(button("Load more")).toBeDefined();
  });

  it("shows the empty state, and a no-match state with Clear when filtered", async () => {
    await mount();
    expect(text()).toContain("No events");
    act(() => root.unmount());
    root = createRoot(container);
    window.history.replaceState(null, "", "/audit/activity?dc=dc1.test");
    await mount();
    expect(text()).toContain("No events match these filters");
    expect(urls.at(-1)!.searchParams.get("dc")).toBe("dc1.test");
  });

  it("shows a no-access state on 403 without filters or a retry", async () => {
    answer = () => json(403, { type: "about:blank", title: "Forbidden", status: 403 });
    await mount();
    expect(text()).toContain("You do not have access to the audit trail");
    expect(button("Try again")).toBeUndefined();
    expect(document.querySelector("form")).toBeNull();
  });

  it("shows an error with a trace ID and retries", async () => {
    answer = () => json(500, { type: "about:blank", title: "Down", status: 500, traceId: "tr-9" });
    await mount();
    expect(text()).toContain("Down");
    expect(text()).toContain("tr-9");
    answer = () => json(200, { items: [event(1)], nextCursor: null });
    await act(async () => button("Try again")!.click());
    await flush();
    expect(document.querySelectorAll("tbody tr")).toHaveLength(1);
  });

  it("refuses a malformed target before any request and sends valid filters", async () => {
    await mount();
    const before = urls.length;
    fill("Target (object GUID)", "not-a-guid");
    await act(async () => button("Apply filters")!.click());
    expect(text()).toContain("Enter an object GUID");
    expect(urls.length).toBe(before);
    fill("Target (object GUID)", GUID.toUpperCase());
    fill("Domain controller", "dc1.test");
    await act(async () => button("Apply filters")!.click());
    await flush();
    expect(window.location.search).toContain(`target=${GUID}`);
    const last = urls.at(-1)!;
    expect(last.searchParams.get("target")).toBe(GUID);
    expect(last.searchParams.get("dc")).toBe("dc1.test");
  });
});

describe("audit filters", () => {
  it("turns dates into the API's half-open range", () => {
    const q = queryOf(
      { dc: "", credentialId: "k1", target: "", from: "2026-12-01", to: "2026-12-02" },
      "cur",
    );
    expect(q).toEqual({
      credentialId: "k1",
      from: "2026-12-01T00:00:00.000Z",
      to: "2026-12-03T00:00:00.000Z",
      cursor: "cur",
    });
  });
  it("drops a malformed address filter and rejects an inverted range", () => {
    expect(filtersOf(new URLSearchParams("target=x&from=nope&dc=a")).target).toBe("");
    expect(filtersOf(new URLSearchParams("from=nope")).from).toBe("");
    expect(
      draftErrors({ dc: "", credentialId: "", target: "", from: "2026-12-02", to: "2026-12-01" })
        .to,
    ).toBeDefined();
  });
});
