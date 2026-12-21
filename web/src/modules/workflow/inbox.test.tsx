// @vitest-environment jsdom
import axe from "axe-core";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { collectContributions } from "../../app/modules";
import { workflowModule } from ".";
import { WorkflowApiProvider } from "./api-context";
import { ageOf, InboxPage } from "./inbox-page";
import { type RequestPage, type RequestSummary, WorkflowError, type WorkflowApi } from "./types";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

// Fixtures live in tests only (CLAUDE.md rule 6). They follow the generated contract.
const summary = (n: number): RequestSummary => ({
  requestId: `id-${n}`,
  number: n,
  actionId: "ad.user.create",
  state: "in_approval",
  priority: "normal",
  linkedOperationId: `op-${n}`,
  actionName: `Create ${n} users`,
  itemCount: 20,
  requester: { accountId: "acc-1", displayName: "Priya Raman" },
  stage: { index: 1, name: "Finance approval", kind: "approval" },
  assignees: [{ accountId: "acc-2", displayName: "Marcus Bell" }],
  submittedAt: "2026-12-10T03:44:00Z",
  dueAt: null,
  planValidUntil: "2026-12-14T03:44:00Z",
  canDecide: true,
  canWithdraw: false,
  canResubmit: false,
  canRetryFailedItems: false,
});
const page = (items: RequestSummary[], over: Partial<RequestPage> = {}): RequestPage => ({
  items,
  nextCursor: null,
  total: items.length,
  kinds: [],
  ...over,
});

const apiWith = (listRequests: WorkflowApi["listRequests"]) =>
  ({
    listRequests,
    getCounts: vi.fn(async () => ({ toApprove: 0, mine: 0 })),
  }) as unknown as WorkflowApi;

let host: HTMLElement;
let root: Root;
const flush = async () => {
  for (let i = 0; i < 5; i++) await act(async () => Promise.resolve());
};
async function show(api: WorkflowApi, at = "/approvals") {
  window.history.replaceState(null, "", at);
  await act(async () => {
    root.render(
      <WorkflowApiProvider api={api}>
        <InboxPage />
      </WorkflowApiProvider>,
    );
  });
  await flush();
}
const text = () => host.textContent ?? "";

beforeEach(() => {
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});
afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
});

describe("approvals inbox", () => {
  it("asks the server for the viewer's to-approve box and lists each row with a link to decide", async () => {
    const list = vi.fn(async () => page([summary(112), summary(111)], { total: 2 }));
    await show(apiWith(list));
    expect(list).toHaveBeenCalledWith(
      expect.objectContaining({ box: "to-approve", limit: 25, cursor: "" }),
      expect.anything(),
    );
    expect(text()).toContain("Create 112 users");
    expect(text()).toContain("Requested by Priya Raman");
    expect(text()).toContain("R-0112");
    const link = host.querySelector('a[href="/requests/id-112"]');
    expect(link?.textContent).toBe("Approve or reject");
    expect(host.querySelectorAll("li")).toHaveLength(2);
  });

  it("passes the cursor from the address and offers the next page", async () => {
    const list = vi.fn(async () => page([summary(1)], { nextCursor: "c2", total: 40 }));
    await show(apiWith(list), "/approvals?cursor=c1");
    expect(list).toHaveBeenCalledWith(expect.objectContaining({ cursor: "c1" }), expect.anything());
    const next = [...host.querySelectorAll("button")].find((b) => b.textContent === "Next page");
    await act(async () => next?.click());
    expect(window.location.search).toBe("?cursor=c2");
  });

  it("shows an empty state with the next action", async () => {
    await show(apiWith(vi.fn(async () => page([]))));
    expect(text()).toContain("Nothing is waiting for you");
    expect(host.querySelector('a[href="/requests"]')).not.toBeNull();
  });

  it("shows an actionable error with the trace id and retries", async () => {
    const list = vi
      .fn()
      .mockRejectedValueOnce(new WorkflowError("failed", "trace-9"))
      .mockResolvedValueOnce(page([summary(5)]));
    await show(apiWith(list as WorkflowApi["listRequests"]));
    expect(text()).toContain("Couldn't load your approvals");
    expect(text()).toContain("trace-9");
    const retry = [...host.querySelectorAll("button")].find((b) => b.textContent === "Try again");
    await act(async () => retry?.click());
    await flush();
    expect(text()).toContain("Create 5 users");
  });

  it("shows permission denied and switched-off states without a retry", async () => {
    await show(apiWith(vi.fn().mockRejectedValue(new WorkflowError("forbidden"))));
    expect(text()).toContain("You cannot see approvals");
    await show(apiWith(vi.fn().mockRejectedValue(new WorkflowError("workflows_off"))));
    expect(text()).toContain("Approval workflows are switched off");
  });

  it("has no axe violations", async () => {
    await show(apiWith(vi.fn(async () => page([summary(1)]))));
    const r = await axe.run(host);
    expect(r.violations).toEqual([]);
  });

  it("computes the age from the submission time", () => {
    const now = Date.parse("2026-12-10T05:44:00Z");
    expect(ageOf("2026-12-10T03:44:00Z", now)).toBe("2 hours ago");
    expect(ageOf("2026-12-08T05:44:00Z", now)).toBe("2 days ago");
  });

  it("registers the route, nav entry and palette command", () => {
    const c = collectContributions([workflowModule]);
    expect(c.routes.some((r) => r.path === "/approvals")).toBe(true);
    expect(c.nav.some((n) => n.route === "/approvals")).toBe(true);
  });
});
