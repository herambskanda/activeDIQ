// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { createApiClient } from "../../api/client";
import { ObjectPage } from "./object-page";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

// Fixtures live in tests only (CLAUDE.md rule 6).
const GUID = "3f9c1e52-7a4b-4d0e-9b1a-0c5e8d2a6f10";
const CONN = "0b6f2c9e-18a4-4d73-8e5a-7c3d9f1e2a64";
const object = (over: Record<string, unknown>) => ({
  objectGuid: GUID,
  connection: { id: CONN, name: "corp.example.test" },
  state: "live",
  displayName: "Sample",
  name: "Sample",
  dn: "CN=Sample,DC=corp",
  locked: null,
  ...over,
});
const member = (name: string, over: Record<string, unknown> = {}) => ({
  objectGuid: `00000000-0000-4000-8000-${name.padStart(12, "0")}`,
  kind: "user",
  name,
  enabled: true,
  viaPath: [],
  ...over,
});

let calls: URL[];
let obj: unknown;
let members: (url: URL) => Response;
let container: HTMLElement;
let root: Root;

const json = (status: number, body: unknown) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const client = () =>
  createApiClient({
    baseUrl: "http://localhost/api/v1",
    fetch: async (req) => {
      const url = new URL(req.url);
      calls.push(url);
      if (url.pathname.endsWith("/members")) return members(url);
      if (url.pathname.endsWith("/history")) {
        return json(200, {
          object: { kind: "group", state: "live", name: "Sample", dn: "CN=Sample" },
          items: [],
          nextCursor: null,
          retention: { policy: "sinceFirstSync", since: null },
        });
      }
      return json(200, obj);
    },
  });
async function mount(path: string) {
  window.history.replaceState(null, "", path);
  await act(async () => {
    root.render(<ObjectPage client={client()} />);
  });
}
const text = () => container.textContent ?? "";
const tabs = () => [...container.querySelectorAll('[role="tab"]')].map((t) => t.textContent);
const memberCalls = () => calls.filter((u) => u.pathname.endsWith("/members"));

beforeEach(() => {
  calls = [];
  obj = object({ kind: "group", groupScope: "global", groupType: "security" });
  members = () =>
    json(200, {
      directCount: 2,
      effectiveCount: 312,
      items: [member("alice"), member("bob", { enabled: false, viaPath: ["Finance", "Payroll"] })],
      more: true,
      asOf: null,
    });
  container = document.createElement("div");
  document.body.append(container);
  root = createRoot(container);
});
afterEach(async () => {
  await act(async () => root.unmount());
  container.remove();
});

describe("group page", () => {
  it("links a member to its object page and leaves a kind with no page as text", async () => {
    const g = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    members = () =>
      json(200, {
        directCount: 2,
        effectiveCount: 2,
        items: [
          member("Ada", { objectGuid: g }),
          member("Unit", { objectGuid: g.replace("a", "b"), kind: "ou" }),
        ],
        more: false,
        asOf: null,
      });
    await mount(`/directory/groups/${GUID}`);
    const link = container.querySelector<HTMLAnchorElement>(
      'td a, th a[href*="/directory/users/"]',
    );
    expect(link?.textContent).toBe("Ada");
    expect(link?.getAttribute("href")).toBe(`/directory/users/${g}?connection=${CONN}`);
    expect(container.querySelectorAll("tbody a")).toHaveLength(1);
  });
  it("opens on Members with both counts, marks disabled members and switches to effective", async () => {
    await mount(`/directory/groups/${GUID}`);
    expect(tabs()).toEqual(["Members", "Attributes", "History"]);
    expect(memberCalls()[0]?.searchParams.get("view")).toBe("direct");
    expect(memberCalls()[0]?.searchParams.get("connection")).toBe(CONN);
    expect(text()).toContain("Group · Global · Security");
    expect(text()).toContain("Direct (2)");
    expect(text()).toContain("Effective (312)");
    expect(text()).toContain("Disabled, still counts");
    expect(text()).toContain("Showing 2 of 2");
    expect(text()).not.toContain("Finance → Payroll");
    const effective = [...container.querySelectorAll("label")].find((l) =>
      l.textContent?.includes("Effective"),
    );
    await act(async () => {
      effective?.querySelector("input")?.click();
    });
    expect(window.location.search).toBe("?mview=effective");
    expect(memberCalls().at(-1)?.searchParams.get("view")).toBe("effective");
    expect(text()).toContain("Finance → Payroll");
    expect(text()).toContain("Showing 2 of 312");
  });

  it("never reads a partial count as exact", async () => {
    members = () =>
      json(200, {
        directCount: 2,
        effectiveCount: 312,
        effectivePartial: true,
        items: [member("alice")],
        more: true,
        asOf: null,
      });
    await mount(`/directory/groups/${GUID}?mview=effective`);
    expect(text()).toContain("Direct (2)");
    expect(text()).toContain("Effective (at least 312)");
    expect(text()).toContain("Showing 1 of at least 312");
    expect(text()).toContain("These counts may be lower than the real number");
  });

  it("says a membership too large to list has no list and no count", async () => {
    members = () =>
      json(200, { directCount: null, effectiveCount: null, items: [], more: false, asOf: null });
    await mount(`/directory/groups/${GUID}`);
    expect(text()).toContain("Membership is too large to list");
    expect(text()).not.toContain("Direct (");
  });

  it("says when there are no members, and retries a failed read", async () => {
    members = () => json(503, { type: "about:blank", title: "t", status: 503, traceId: "trace-m" });
    await mount(`/directory/groups/${GUID}`);
    expect(text()).toContain("trace-m");
    members = () =>
      json(200, { directCount: 0, effectiveCount: 0, items: [], more: false, asOf: null });
    await act(async () => {
      [...container.querySelectorAll("button")].find((b) => b.textContent === "Try again")?.click();
    });
    expect(text()).toContain("No direct members that you can see.");
  });
});

describe("computer and contact pages", () => {
  it("shows a computer's operating system and reads its history as a computer", async () => {
    obj = object({ kind: "computer", operatingSystem: "Windows Server 2022", enabled: true });
    await mount(`/directory/computers/${GUID}`);
    expect(tabs()).toEqual(["Overview", "Attributes", "History"]);
    expect(text()).toContain("Operating system");
    expect(text()).toContain("Windows Server 2022");
    expect(text()).not.toContain("Password expires");
    expect(calls.some((u) => u.pathname.endsWith(`/computers/${GUID}/history`))).toBe(true);
  });

  it("shows a contact's mail and company and no sign-in facts", async () => {
    obj = object({ kind: "contact", mail: "sam@partner.example", company: "Partner Co" });
    await mount(`/directory/contacts/${GUID}?tab=attributes`);
    expect(text()).toContain("sam@partner.example");
    expect(text()).toContain("Partner Co");
    expect(text()).not.toContain("Logon name");
  });
});
